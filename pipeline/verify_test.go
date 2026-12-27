package pipeline

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMutatePoint(t *testing.T) {
	req := Request{
		Method:  "GET",
		URL:     "http://example.test/api?id=1&x=2",
		Headers: map[string]string{"X-User": "alice"},
	}
	out, err := SetPoint(req, "query:id", "2", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := out.URL; !strings.Contains(got, "id=2") {
		t.Fatalf("query not set: %s", got)
	}
	if req.URL != "http://example.test/api?id=1&x=2" {
		t.Fatalf("original request mutated: %s", req.URL)
	}
	out, err = SetPoint(req, "header:X-User", "bob", false)
	if err != nil {
		t.Fatal(err)
	}
	if out.Headers["X-User"] != "bob" {
		t.Fatalf("header not set: %v", out.Headers)
	}
	out, err = SetPoint(req, "header:X-User", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Headers["X-User"]; ok {
		t.Fatalf("header not removed: %v", out.Headers)
	}
	if _, err := SetPoint(req, "cookie:x", "1", false); err != nil {
		t.Fatalf("cookie point: %v", err)
	}
	if _, err := SetPoint(req, "bogus:x", "1", false); err == nil {
		t.Fatal("expected unsupported point error")
	}
}

func TestBaselineControl(t *testing.T) {
	c := Candidate{
		Class: "idor", Point: "query:id",
		Request: Request{Method: "GET", URL: "http://example.test/api?id=1"},
		Hint:    map[string]string{"other_id": "2"},
	}
	neg, err := baselineControlRequest(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(neg.URL, "id=1") {
		t.Fatalf("expected original id in control, got %s", neg.URL)
	}
	// Header absent in baseline -> control removes it.
	auth := Candidate{
		Class: "auth_bypass", Point: "header:X-Forwarded-For",
		Request: Request{Method: "GET", URL: "http://example.test/admin"},
	}
	neg, err = baselineControlRequest(auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := neg.Headers["X-Forwarded-For"]; ok {
		t.Fatalf("expected header absent in control, got %v", neg.Headers)
	}
}

func TestDemoPipelineEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	script := filepath.Join("..", "demo", "vulnapp.py")
	target, err := StartDemoTarget(script)
	if err != nil {
		t.Fatalf("start demo target: %v", err)
	}
	defer target.Stop()

	outDir := t.TempDir()
	res, err := New(Config{Workers: 4, Timeout: 5 * time.Second, OutDir: outDir}).Run(
		context.Background(), DemoCandidates(target.BaseURL),
	)
	if err != nil {
		t.Fatalf("run pipeline: %v", err)
	}
	if len(res.Findings) != 9 {
		t.Fatalf("want 9 findings, got %d", len(res.Findings))
	}
	for _, f := range res.Findings {
		if f.Tier != TierVerified {
			t.Errorf("%s (%s): tier=%s reason=%s", f.ID, f.Class, f.Tier, f.Reason)
		}
		wantEvidence := 3 // 2 positive replays + 1 negative control for single-step proofs
		if f.ID == "demo-chain-idor" || f.ID == "demo-sqli-boolean" || f.ID == "demo-sqli-time" {
			wantEvidence = 6 // 2 steps x (2 positive replays + 1 negative control)
		}
		if len(f.Evidence) != wantEvidence {
			t.Errorf("%s: want %d evidence records, got %d", f.ID, wantEvidence, len(f.Evidence))
		}
	}
	if res.Metrics.Verified != 9 || res.Metrics.Candidates != 9 {
		t.Fatalf("unexpected metrics: %+v", res.Metrics)
	}
	if len(res.Recipes) != 9 {
		t.Fatalf("want 9 recipes, got %d", len(res.Recipes))
	}
	// Artifacts exist.
	for _, name := range []string{"findings.json", "metrics.json", "recipes.json"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Errorf("missing artifact %s: %v", name, err)
		}
	}
}

func TestDedupeCollapsesSameSink(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	cands := []Candidate{
		{ID: "a", Class: "xss", Title: "one", Point: "query:q", Request: Request{Method: "GET", URL: srv.URL + "/p?q=1"}},
		{ID: "b", Class: "xss", Title: "two", Point: "query:q", Request: Request{Method: "GET", URL: srv.URL + "/p?q=2"}},
		{ID: "c", Class: "sqli", Title: "three", Point: "query:q", Request: Request{Method: "GET", URL: srv.URL + "/p?q=1"}},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 2, Timeout: 2 * time.Second}).Run(context.Background(), cands)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("want 2 unique findings, got %d", len(res.Findings))
	}
	if res.Metrics.Deduped != 1 {
		t.Fatalf("want 1 deduped, got %d", res.Metrics.Deduped)
	}
}

func TestFlakeAndControlFailure(t *testing.T) {
	var flakyCount atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/flaky", func(w http.ResponseWriter, r *http.Request) {
		n := flakyCount.Add(1)
		if n%2 == 1 {
			_, _ = w.Write([]byte("<svg/onload=alert(1)>"))
			return
		}
		_, _ = w.Write([]byte("clean"))
	})
	mux.HandleFunc("/always", func(w http.ResponseWriter, r *http.Request) {
		// Always reflects the exploit payload, even for the baseline request.
		_, _ = w.Write([]byte("<svg/onload=alert(1)>"))
	})
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("nothing here"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mk := func(id, path string) Candidate {
		return Candidate{
			ID: id, Class: "xss", Title: id, Point: "query:name",
			Request: Request{Method: "GET", URL: srv.URL + path},
			Hint:    map[string]string{"payload": "<svg/onload=alert(1)>"},
		}
	}
	cands := []Candidate{
		mk("flaky", "/flaky?name=alice"),
		mk("always", "/always?name=alice"),
		mk("safe", "/safe?name=alice"),
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 3, Timeout: 2 * time.Second}).Run(context.Background(), cands)
	if err != nil {
		t.Fatal(err)
	}
	tiers := map[string]Tier{}
	for _, f := range res.Findings {
		tiers[f.ID] = f.Tier
	}
	if tiers["flaky"] != TierFlaky {
		t.Errorf("flaky: want %s, got %s", TierFlaky, tiers["flaky"])
	}
	if tiers["always"] != TierReproduced {
		t.Errorf("always: want %s, got %s", TierReproduced, tiers["always"])
	}
	if tiers["safe"] != TierCandidate {
		t.Errorf("safe: want %s, got %s", TierCandidate, tiers["safe"])
	}
	if res.Metrics.ControlFailures != 1 {
		t.Errorf("want 1 control failure, got %d", res.Metrics.ControlFailures)
	}
}
