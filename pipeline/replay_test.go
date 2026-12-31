package pipeline

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func replayXSSServer(vulnerable *atomic.Bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if vulnerable.Load() && strings.Contains(q, "replay-probe") {
			_, _ = w.Write([]byte(q))
			return
		}
		_, _ = w.Write([]byte("clean page"))
	}))
}

func TestReplayReportsFixedAndOpen(t *testing.T) {
	var vulnerable atomic.Bool
	vulnerable.Store(true)
	srv := replayXSSServer(&vulnerable)
	defer srv.Close()

	cand := Candidate{
		ID: "xss-replay", Class: "xss", Title: "Reflected XSS", Point: "query:q",
		Request: Request{Method: "GET", URL: srv.URL + "/greet?q=hi"},
		Hint:    map[string]string{"payload": "replay-probe"},
	}
	runDir := t.TempDir()
	res, err := New(Config{OutDir: runDir, Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []Candidate{cand})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Recipes) != 1 || res.Recipes[0].Candidate == nil {
		t.Fatalf("recipe missing stored candidate: %+v", res.Recipes)
	}
	if res.Recipes[0].ID != "xss-replay" {
		t.Fatalf("recipe id = %q, want xss-replay", res.Recipes[0].ID)
	}
	recipePath := filepath.Join(runDir, "recipes.json")
	before, err := os.ReadFile(recipePath)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(recipePath); err == nil && st.Mode().Perm() != 0o600 {
		t.Errorf("recipes.json mode = %o, want 600", st.Mode().Perm())
	}

	recipes, err := LoadRecipes(runDir)
	if err != nil {
		t.Fatal(err)
	}

	// Fix lands: payload no longer reflected.
	vulnerable.Store(false)
	report, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Replay(context.Background(), recipes)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 1 || report.Fixed != 1 || report.Open != 0 || report.Unfixed() != 0 {
		t.Fatalf("fixed replay summary: %+v", report)
	}
	if len(report.Entries) != 1 || report.Entries[0].Status != ReplayFixed {
		t.Fatalf("entry = %+v, want status fixed", report.Entries)
	}
	if _, err := os.Stat(filepath.Join(report.OutDir, "replay.json")); err != nil {
		t.Errorf("missing replay.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(report.OutDir, "findings.json")); err != nil {
		t.Errorf("missing findings.json: %v", err)
	}

	// Source recipes untouched by replay.
	after, err := os.ReadFile(recipePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("replay modified source recipes.json")
	}

	// Bug returns: proof still reproduces.
	vulnerable.Store(true)
	report, err = New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Replay(context.Background(), recipes)
	if err != nil {
		t.Fatal(err)
	}
	if report.Open != 1 || report.Fixed != 0 || report.Unfixed() != 1 {
		t.Fatalf("open replay summary: %+v", report)
	}
	if report.Entries[0].Status != ReplayOpen {
		t.Fatalf("entry status = %q, want open", report.Entries[0].Status)
	}
}

func TestReplaySkipsLegacyRecipe(t *testing.T) {
	recipes := []Recipe{
		{Class: "xss", Stack: "python", Point: "query:q", Payload: "p", Steps: 1, VerifiedCount: 2},
	}
	report, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: time.Second}).Replay(context.Background(), recipes)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 1 || report.Skipped != 1 || report.Fixed != 0 {
		t.Fatalf("summary = %+v", report)
	}
	if report.Entries[0].Status != ReplaySkipped {
		t.Fatalf("status = %q, want skipped", report.Entries[0].Status)
	}
}

func TestRewriteTarget(t *testing.T) {
	c := Candidate{
		Request: Request{Method: "GET", URL: "https://old.test/search?q=widget&x=%2F"},
		Chain: []Step{
			{Name: "form", Request: Request{Method: "GET", URL: "https://old.test/ticket/form"}},
			{Name: "submit", Request: Request{Method: "POST", URL: "/ticket?id=1&csrf={{token}}"}},
		},
	}
	if err := RewriteTarget(&c, "https://staging.test/app/"); err != nil {
		t.Fatal(err)
	}
	if got, want := c.Request.URL, "https://staging.test/app/search?q=widget&x=%2F"; got != want {
		t.Errorf("request URL = %q, want %q", got, want)
	}
	if got, want := c.Chain[0].Request.URL, "https://staging.test/app/ticket/form"; got != want {
		t.Errorf("chain[0] URL = %q, want %q", got, want)
	}
	if got, want := c.Chain[1].Request.URL, "https://staging.test/app/ticket?id=1&csrf={{token}}"; got != want {
		t.Errorf("chain[1] URL = %q, want %q", got, want)
	}
	// Rewriting again to the same target is idempotent.
	if err := RewriteTarget(&c, "https://staging.test/app"); err != nil {
		t.Fatal(err)
	}
	if got, want := c.Request.URL, "https://staging.test/app/search?q=widget&x=%2F"; got != want {
		t.Errorf("idempotent request URL = %q, want %q", got, want)
	}
	if err := RewriteTarget(&c, "staging.test"); err == nil {
		t.Error("want error for target without scheme/host")
	}
}

func TestReplayAgainstNewBuildTarget(t *testing.T) {
	var oldVuln, newVuln atomic.Bool
	oldVuln.Store(true)
	newVuln.Store(true)
	oldSrv := replayXSSServer(&oldVuln)
	defer oldSrv.Close()
	newSrv := replayXSSServer(&newVuln)
	defer newSrv.Close()

	cand := Candidate{
		ID: "xb", Class: "xss", Title: "XSS", Point: "query:q",
		Request: Request{Method: "GET", URL: oldSrv.URL + "/greet?q=hi"},
		Hint:    map[string]string{"payload": "replay-probe"},
	}
	runDir := t.TempDir()
	if _, err := New(Config{OutDir: runDir, Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []Candidate{cand}); err != nil {
		t.Fatal(err)
	}
	recipes, err := LoadRecipes(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(recipes) != 1 {
		t.Fatalf("want 1 recipe, got %d", len(recipes))
	}
	oldVuln.Store(false) // only the new build is vulnerable now
	if err := RewriteRecipesTarget(recipes, newSrv.URL); err != nil {
		t.Fatal(err)
	}
	report, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Replay(context.Background(), recipes)
	if err != nil {
		t.Fatal(err)
	}
	if report.Open != 1 {
		t.Fatalf("want 1 open against new build, got %+v", report)
	}
}
