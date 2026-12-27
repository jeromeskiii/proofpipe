package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestScopeBlocksRedirectsAndLogin(t *testing.T) {
	var outsideCalls atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outsideCalls.Add(1)
		_, _ = w.Write([]byte("outside"))
	}))
	defer outside.Close()
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside.URL+"/landing", http.StatusFound)
	}))
	defer inside.Close()
	allowed := []string{strings.TrimPrefix(inside.URL, "http://")}
	cands := []Candidate{{
		ID: "redirect", Class: "xss", Title: "redirect", Point: "query:q",
		Request: Request{Method: "GET", URL: inside.URL + "/go?q=1"},
	}}
	res, err := New(Config{OutDir: t.TempDir(), AllowedHosts: allowed, Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), cands)
	if err != nil {
		t.Fatal(err)
	}
	if outsideCalls.Load() != 0 {
		t.Fatalf("redirect followed out of scope: outside calls=%d", outsideCalls.Load())
	}
	if res.Findings[0].Tier != TierCandidate {
		t.Fatalf("expected candidate after blocked redirect, got %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}

	var loginCalls atomic.Int64
	loginSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loginCalls.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "x", Path: "/"})
		_, _ = w.Write([]byte("ok"))
	}))
	defer loginSrv.Close()
	sess := &Session{Login: &Request{Method: "GET", URL: loginSrv.URL + "/login"}}
	_, err = New(Config{OutDir: t.TempDir(), AllowedHosts: allowed, Session: sess, Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), cands)
	if err == nil || !strings.Contains(err.Error(), "bootstrap session") {
		t.Fatalf("expected out-of-scope login error, got %v", err)
	}
	if loginCalls.Load() != 0 {
		t.Fatalf("out-of-scope login request was sent: calls=%d", loginCalls.Load())
	}
}

func TestCallbackPathBoundary(t *testing.T) {
	cb, err := NewCallbackServer()
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	mark := cb.Mark()
	resp, err := http.Get(cb.BaseURL() + "/cb/t10")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if cb.HitSince(mark, "/cb/t1") {
		t.Fatal("/cb/t1 should not match /cb/t10")
	}
	if !cb.HitSince(mark, "/cb/t10") {
		t.Fatal("/cb/t10 should match itself")
	}
	resp, err = http.Get(cb.BaseURL() + "/cb/t10/extra")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !cb.HitSince(mark, "/cb/t10") {
		t.Fatal("/cb/t10 should match path boundary /cb/t10/extra")
	}
}

func TestSSRFUniqueAttemptTokensAndStableRecipe(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if u == "" || u == "none" {
			_, _ = w.Write([]byte("none"))
			return
		}
		resp, err := http.Get(u)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = resp.Body.Close()
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()
	cand := Candidate{
		ID: "ssrf", Class: "ssrf", Title: "ssrf", Point: "query:url",
		Request: Request{Method: "GET", URL: target.URL + "/fetch?url=none"},
	}
	recipeDir := t.TempDir()
	for i := 0; i < 2; i++ {
		res, err := New(Config{OutDir: t.TempDir(), RecipeDir: recipeDir, Workers: 1, Timeout: 3 * time.Second}).Run(context.Background(), []Candidate{cand})
		if err != nil {
			t.Fatal(err)
		}
		f := res.Findings[0]
		if f.Tier != TierVerified {
			t.Fatalf("run %d: expected verified, got %s (%s)", i, f.Tier, f.Reason)
		}
		if len(res.Recipes) != 1 || res.Recipes[0].VerifiedCount != i+1 {
			t.Fatalf("run %d: SSRF recipe should stay stable, got %+v", i, res.Recipes)
		}
		var posURLs []string
		for _, ev := range f.Evidence {
			if ev.Sequence != "pos_1" && ev.Sequence != "pos_2" {
				continue
			}
			u, err := url.Parse(ev.Request.URL)
			if err != nil {
				t.Fatal(err)
			}
			posURLs = append(posURLs, u.Query().Get("url"))
		}
		if len(posURLs) != 2 || !strings.Contains(posURLs[0], "-p1") || !strings.Contains(posURLs[1], "-p2") || posURLs[0] == posURLs[1] {
			t.Fatalf("attempts should use distinct tokens, got %v", posURLs)
		}
	}
}

func TestHostHeaderApplied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("host=" + r.Host))
	}))
	defer srv.Close()
	cand := Candidate{
		ID: "host", Class: "auth_bypass", Title: "host", Point: "header:Host",
		Request: Request{Method: "GET", URL: srv.URL + "/admin"},
		Hint:    map[string]string{"payload": "admin.internal", "marker": "host=admin.internal"},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []Candidate{cand})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("expected verified host header proof, got %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}
}

func TestChainJarOverridesStaticCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/set":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "new", Path: "/"})
			_, _ = w.Write([]byte("set"))
		case "/check":
			sid, err1 := r.Cookie("sid")
			theme, err2 := r.Cookie("theme")
			if err1 != nil || err2 != nil || sid.Value != "new" || theme.Value != "dark" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("bad cookies"))
				return
			}
			_, _ = w.Write([]byte("<html>" + r.URL.Query().Get("q") + "</html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	cand := Candidate{
		ID: "jar", Class: "xss", Title: "jar", Point: "query:q",
		TargetStep: "check",
		Chain: []Step{
			{Name: "set", Request: Request{Method: "GET", URL: srv.URL + "/set"}},
			{Name: "check", Request: Request{
				Method:  "GET",
				URL:     srv.URL + "/check?q=seed",
				Headers: map[string]string{"Cookie": "sid=old; theme=dark"},
			}},
		},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []Candidate{cand})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("expected verified with jar winning over static cookie, got %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}
}

func TestMergeSessionsCaseInsensitiveAndClone(t *testing.T) {
	base := &Session{
		Headers: map[string]string{"Authorization": "Bearer env"},
		Login:   &Request{URL: "http://a", Headers: map[string]string{"X-Login": "env"}},
	}
	over := &Session{
		Headers: map[string]string{"authorization": "Bearer cli"},
		Login:   &Request{URL: "http://b", Headers: map[string]string{"X-Login": "cli"}},
	}
	merged := MergeSessions(base, over)
	if len(merged.Headers) != 1 || headerValue(merged.Headers, "Authorization") != "Bearer cli" {
		t.Fatalf("case-insensitive header merge failed: %#v", merged.Headers)
	}
	over.Login.Headers["X-Login"] = "mutated"
	if merged.Login == nil || merged.Login.Headers["X-Login"] != "cli" {
		t.Fatalf("merged login headers should be cloned: %#v", merged.Login)
	}
	req := merged.Apply(Request{Method: "GET", URL: "http://example.test/", Headers: map[string]string{}})
	if got := headerValue(req.Headers, "Authorization"); got != "Bearer cli" {
		t.Fatalf("applied authorization = %q, want Bearer cli", got)
	}
}

func TestBootstrapIgnoresExpiredCookies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "old", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "", Path: "/", Expires: time.Unix(0, 0).UTC()})
		http.SetCookie(w, &http.Cookie{Name: "live", Value: "1", Path: "/"})
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	sess := &Session{Login: &Request{Method: "GET", URL: srv.URL + "/login"}}
	if err := sess.Bootstrap(context.Background(), srv.Client(), 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, ok := sess.Cookies["sid"]; ok {
		t.Fatalf("expired cookie should be removed: %#v", sess.Cookies)
	}
	if sess.Cookies["live"] != "1" {
		t.Fatalf("live cookie missing: %#v", sess.Cookies)
	}
}

func TestCheckStepFromCandidate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/reflect":
			_, _ = w.Write([]byte("<html>" + r.URL.Query().Get("q") + "</html>"))
		case "/clean":
			_, _ = w.Write([]byte("clean"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	mk := func(checkStep string) Candidate {
		return Candidate{
			ID: "step-check", Class: "xss", Title: "step check", Point: "query:q",
			TargetStep: "first", CheckStep: checkStep,
			Chain: []Step{
				{Name: "first", Request: Request{Method: "GET", URL: srv.URL + "/reflect?q=seed"}},
				{Name: "second", Request: Request{Method: "GET", URL: srv.URL + "/clean"}},
			},
		}
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []Candidate{mk("first")})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("check_step should target first step; got %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	res, err = New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []Candidate{mk("")})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierCandidate {
		t.Fatalf("without check_step final clean step should fail; got %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	plan := applyCheckStep(Candidate{Hint: map[string]string{"check_step": "first"}}, ProofPlan{
		PositiveChecks: []Check{{Kind: CheckStatusEq, Value: "200"}},
		NegativeChecks: []Check{{Kind: CheckStatusIn, Value: "401,403"}},
	})
	if plan.PositiveChecks[0].Step != "first" || plan.NegativeChecks[0].Step != "first" {
		t.Fatalf("hint.check_step not applied: %+v", plan)
	}
}

func TestRunDoesNotMutateCallerChain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>" + r.URL.Query().Get("q") + "</html>"))
	}))
	defer srv.Close()
	cands := []Candidate{{
		ID: "immutable", Class: "xss", Title: "immutable", Point: "query:q",
		Chain: []Step{{Name: "one", Request: Request{Method: "GET", URL: "/reflect?q=seed"}}},
	}}
	res, err := New(Config{OutDir: t.TempDir(), BaseURL: srv.URL, Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), cands)
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("expected verified, got %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	if got := cands[0].Chain[0].Request.URL; got != "/reflect?q=seed" {
		t.Fatalf("caller chain was mutated: %s", got)
	}
}

func TestPlaceholderSubstitutionEdges(t *testing.T) {
	cases := []struct {
		in   string
		vars map[string]string
		want string
	}{
		{"%7B%7B+token+%7D%7D", map[string]string{"token": "a b"}, "a+b"},
		{"%7B%7B%20token%20%7D%7D", map[string]string{"token": "a b"}, "a+b"},
		{"{{ token }}", map[string]string{"token": "a+b"}, "a+b"},
		{"?x={{urlquery:token}}", map[string]string{"token": "a b"}, "?x=a+b"},
		{"{{token}}", map[string]string{"token": "{{other}}", "other": "OUCH"}, "{{other}}"},
		{"%7B%7Btoken%7D%7D", map[string]string{"token": "{{other}}", "other": "OUCH"}, "%7B%7Bother%7D%7D"},
	}
	for _, tc := range cases {
		got, err := substituteString(tc.in, tc.vars)
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("%q = %q, want %q", tc.in, got, tc.want)
		}
	}
	if _, err := substituteString("%7B%7Bmissing%7D%7D", map[string]string{}); err == nil {
		t.Fatal("expected unresolved encoded variable error")
	}
}

func TestHARAndRawRepeatedHeaders(t *testing.T) {
	har := map[string]any{"log": map[string]any{"entries": []any{map[string]any{
		"request": map[string]any{
			"method": "GET",
			"url":    "http://example.test/p?q=1",
			"headers": []any{
				map[string]any{"name": "Cookie", "value": "a=1"},
				map[string]any{"name": "cookie", "value": "b=2"},
				map[string]any{"name": "X-Test", "value": "one"},
				map[string]any{"name": "x-test", "value": "two"},
			},
		},
	}}}}
	data, err := json.Marshal(har)
	if err != nil {
		t.Fatal(err)
	}
	cands, err := CandidatesFromHAR(data, ImportOptions{Class: "xss", Point: "query:q"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %d", len(cands))
	}
	if got := headerValue(cands[0].Request.Headers, "Cookie"); got != "a=1; b=2" {
		t.Fatalf("HAR repeated cookies = %q", got)
	}
	if got := headerValue(cands[0].Request.Headers, "X-Test"); got != "one, two" {
		t.Fatalf("HAR repeated header = %q", got)
	}
	raw := "GET /p HTTP/1.1\nHost: example.test\nCookie: a=1\nCookie: b=2\n\n"
	req, err := parseRawRequest(raw, "http://example.test")
	if err != nil {
		t.Fatal(err)
	}
	if got := headerValue(req.Headers, "Cookie"); got != "a=1; b=2" {
		t.Fatalf("raw repeated cookies = %q", got)
	}
}

func TestEnvironmentSetupOnlyTeardownAndRelativeHealth(t *testing.T) {
	envDir := t.TempDir()
	marker := filepath.Join(envDir, "ready")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if _, err := os.Stat(marker); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	writeEnvFile(t, envDir, map[string]any{
		"name":           "setup-only",
		"base_url":       srv.URL,
		"health_url":     "/health",
		"health_timeout": "2s",
		"hooks": map[string]any{
			"setup":    map[string]any{"command": "touch ready"},
			"teardown": map[string]any{"command": "rm -f ready; echo teardown >> hooks.log"},
		},
	})
	env, err := LoadEnvironment(envDir)
	if err != nil {
		t.Fatal(err)
	}
	if env.HealthURL != srv.URL+"/health" {
		t.Fatalf("relative health_url not resolved: %q", env.HealthURL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	up, err := env.Up(ctx)
	if err != nil {
		t.Fatalf("setup-only up: %v", err)
	}
	if !up.StartedByUs {
		t.Fatal("setup-only cold provisioning should report StartedByUs=true")
	}
	st, err := env.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Healthy {
		t.Fatal("expected healthy after setup")
	}
	if err := env.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("teardown did not run on Down: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(envDir, "hooks.log"))
	if !strings.Contains(string(data), "teardown") {
		t.Fatalf("teardown hook log missing: %q", string(data))
	}

	// If setup ran and failed, teardown still gets invoked.
	failDir := t.TempDir()
	writeEnvFile(t, failDir, map[string]any{
		"name":           "setup-fail",
		"base_url":       "http://127.0.0.1:9",
		"health_timeout": "200ms",
		"hooks": map[string]any{
			"setup":    map[string]any{"command": "exit 1"},
			"teardown": map[string]any{"command": "echo teardown >> hooks.log"},
		},
	})
	failEnv, err := LoadEnvironment(failDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failEnv.Up(ctx); err == nil {
		t.Fatal("expected setup failure")
	}
	data, _ = os.ReadFile(filepath.Join(failDir, "hooks.log"))
	if !strings.Contains(string(data), "teardown") {
		t.Fatalf("teardown should run after failed setup: %q", string(data))
	}
}

func TestEnvironmentSetupOnlyVerifyTearsDown(t *testing.T) {
	// Guard the CLI-ish path: verifyWithEnv relies on StartedByUs to call Down.
	envDir := t.TempDir()
	marker := filepath.Join(envDir, "ready")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := os.Stat(marker); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("<html>" + r.URL.Query().Get("q") + "</html>"))
	}))
	defer srv.Close()
	writeEnvFile(t, envDir, map[string]any{
		"name":           "setup-verify",
		"base_url":       srv.URL,
		"health_url":     "/health",
		"health_timeout": "2s",
		"hooks": map[string]any{
			"setup":    map[string]any{"command": "touch ready"},
			"teardown": map[string]any{"command": "rm -f ready; echo teardown >> hooks.log"},
		},
	})
	env, err := LoadEnvironment(envDir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	up, err := env.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !up.StartedByUs {
		t.Fatal("expected StartedByUs for setup-only env")
	}
	if err := env.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("marker still exists after down: %v", err)
	}
}
