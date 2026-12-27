package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoginChainCSRFBootstrap(t *testing.T) {
	var getLogin, postLogin atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login-form":
			getLogin.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "pre", Value: "1", Path: "/"})
			_, _ = w.Write([]byte(`<form><input name="csrf" value="tok-42"></form>`))
		case "/login":
			postLogin.Add(1)
			if c, err := r.Cookie("pre"); err != nil || c.Value != "1" {
				http.Error(w, "missing pre cookie", http.StatusForbidden)
				return
			}
			_ = r.ParseForm()
			if r.Form.Get("csrf") != "tok-42" || r.Form.Get("user") != "alice" {
				http.Error(w, "bad csrf", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "good", Path: "/"})
			_, _ = w.Write([]byte("ok"))
		case "/protected":
			if c, err := r.Cookie("sid"); err != nil || c.Value != "good" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("hello " + r.URL.Query().Get("q")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sess := &Session{
		LoginChain: []Step{
			{
				Name:    "csrf-form",
				Request: Request{Method: "GET", URL: srv.URL + "/login-form"},
				Extract: []Extract{{Name: "csrf", Kind: "regex", Pattern: `name="csrf" value="([^"]+)"`}},
			},
			{
				Name: "login-post",
				Request: Request{
					Method:  "POST",
					URL:     srv.URL + "/login",
					Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
					Body:    "user=alice&csrf={{csrf}}",
				},
			},
		},
	}
	c := Candidate{
		ID: "protected-xss", Class: "xss", Point: "query:q",
		Request: Request{Method: "GET", URL: srv.URL + "/protected?q=hello"},
		Hint:    map[string]string{"payload": "csrf-xss-probe"},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 5 * time.Second, Session: sess}).Run(context.Background(), []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	if getLogin.Load() != 1 || postLogin.Load() != 1 {
		t.Fatalf("login chain calls = get:%d post:%d, want 1/1", getLogin.Load(), postLogin.Load())
	}
	if sess.Cookies["sid"] != "good" || sess.Cookies["pre"] != "1" || !sess.Prepared {
		t.Fatalf("session not bootstrapped/cached: %+v cookies=%v prepared=%v", sess, sess.Cookies, sess.Prepared)
	}
}

func TestLoginChainCSRFReloginOn401(t *testing.T) {
	var getLogin, postLogin, protected atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login-form":
			getLogin.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "pre", Value: "1", Path: "/"})
			_, _ = w.Write([]byte(`<input name="csrf" value="tok-99">`))
		case "/login":
			postLogin.Add(1)
			if c, err := r.Cookie("pre"); err != nil || c.Value != "1" {
				http.Error(w, "missing pre cookie", http.StatusForbidden)
				return
			}
			_ = r.ParseForm()
			if r.Form.Get("csrf") != "tok-99" {
				http.Error(w, "bad csrf", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "fresh", Path: "/"})
			_, _ = w.Write([]byte("ok"))
		case "/protected":
			protected.Add(1)
			c, err := r.Cookie("sid")
			if err != nil || c.Value != "fresh" {
				http.Error(w, "expired", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("sid=" + c.Value + " q=" + r.URL.Query().Get("q")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sess := &Session{
		Prepared: true,
		Cookies:  map[string]string{"sid": "stale"},
		LoginChain: []Step{
			{
				Request: Request{Method: "GET", URL: srv.URL + "/login-form"},
				Extract: []Extract{{Name: "csrf", Pattern: `value="([^"]+)"`}},
			},
			{
				Request: Request{
					Method:  "POST",
					URL:     srv.URL + "/login",
					Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
					Body:    "csrf={{csrf}}&user=alice",
				},
			},
		},
	}
	c := Candidate{
		ID: "relogin-xss", Class: "xss", Point: "query:q",
		Request: Request{Method: "GET", URL: srv.URL + "/protected?q=hello"},
		Hint:    map[string]string{"payload": "relogin-probe"},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 5 * time.Second, Session: sess}).Run(context.Background(), []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	if getLogin.Load() != 1 || postLogin.Load() != 1 {
		t.Fatalf("login chain should run once on 401, got get:%d post:%d", getLogin.Load(), postLogin.Load())
	}
	if sess.Cookies["sid"] != "fresh" {
		t.Fatalf("cookie not refreshed: %v", sess.Cookies)
	}
	// Positive retry and the negative control should reuse fresh cookies.
	if protected.Load() < 3 {
		t.Fatalf("expected 401 then retries, protected calls=%d", protected.Load())
	}
}

func TestMultiSessionChain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid := ""
		if ck, err := r.Cookie("sid"); err == nil {
			sid = ck.Value
		}
		_, _ = w.Write([]byte("user=" + r.Header.Get("X-User") + ";sid=" + sid + ";q=" + r.URL.Query().Get("q")))
	}))
	defer srv.Close()

	sess := &Session{
		Headers: map[string]string{"X-Common": "yes"},
		Sessions: map[string]*Session{
			"alice": {Headers: map[string]string{"X-User": "alice"}, Cookies: map[string]string{"sid": "alice-sid"}},
			"bob":   {Headers: map[string]string{"X-User": "bob"}, Cookies: map[string]string{"sid": "bob-sid"}},
		},
	}
	c := Candidate{
		ID: "multi-idor", Class: "xss", Point: "query:q",
		Session: "bob", // default for steps that do not choose a profile
		Chain: []Step{
			{Name: "alice-step", Session: "alice", Request: Request{Method: "GET", URL: srv.URL + "/whoami?q=alice-value"}},
			{Name: "bob-step", Request: Request{Method: "GET", URL: srv.URL + "/whoami?q=bob-value"}},
		},
		Hint: map[string]string{"payload": "multi-probe"},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 5 * time.Second, Session: sess}).Run(context.Background(), []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	var aliceEv, bobEv *Evidence
	for i := range res.Findings[0].Evidence {
		ev := &res.Findings[0].Evidence[i]
		if ev.Sequence != "pos_1" {
			continue
		}
		switch ev.Step {
		case "alice-step":
			aliceEv = ev
		case "bob-step":
			bobEv = ev
		}
	}
	if aliceEv == nil || bobEv == nil {
		t.Fatalf("missing evidence steps: %+v", res.Findings[0].Evidence)
	}
	if !strings.Contains(aliceEv.Response.Body, "user=alice;sid=alice-sid") {
		t.Fatalf("alice step used wrong identity: %s", aliceEv.Response.Body)
	}
	if !strings.Contains(bobEv.Response.Body, "user=bob;sid=bob-sid") || !strings.Contains(bobEv.Response.Body, "multi-probe") {
		t.Fatalf("bob step used wrong identity/payload: %s", bobEv.Response.Body)
	}

	// Unknown profile is reported per candidate rather than panicking.
	bad := c
	bad.ID = "missing-profile"
	bad.Chain = nil
	bad.Session = "nobody"
	bad.Request = Request{Method: "GET", URL: srv.URL + "/whoami?q=x"}
	res, err = New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 5 * time.Second, Session: sess}).Run(context.Background(), []Candidate{bad})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierCandidate || !strings.Contains(res.Findings[0].Reason, `unknown session "nobody"`) {
		t.Fatalf("unexpected unknown-session finding: %+v", res.Findings[0])
	}
}

func TestEnvironmentLoginChainAnd401Relogin(t *testing.T) {
	var getLogin, postLogin atomic.Int32
	var staleOnce atomic.Bool
	staleOnce.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			_, _ = w.Write([]byte("ok"))
		case "/login-form":
			getLogin.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "pre", Value: "1", Path: "/"})
			_, _ = w.Write([]byte(`<input name="csrf" value="tok-env">`))
		case "/login":
			postLogin.Add(1)
			if c, err := r.Cookie("pre"); err != nil || c.Value != "1" {
				http.Error(w, "missing pre", http.StatusForbidden)
				return
			}
			_ = r.ParseForm()
			if r.Form.Get("csrf") != "tok-env" {
				http.Error(w, "bad csrf", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "env-good", Path: "/"})
			_, _ = w.Write([]byte("ok"))
		case "/protected":
			ck, err := r.Cookie("sid")
			if err != nil || ck.Value != "env-good" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			// Force one 401 even with good cookies to exercise env 401 re-login.
			if staleOnce.Swap(false) {
				http.Error(w, "expired once", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("env:" + r.URL.Query().Get("q")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	envDir := t.TempDir()
	cfgJSON := map[string]any{
		"name":       "csrf-env",
		"base_url":   srv.URL,
		"health_url": "/health",
		"login_chain": []map[string]any{
			{
				"name":    "form",
				"request": map[string]any{"method": "GET", "url": "/login-form"},
				"extract": []map[string]any{{"name": "csrf", "pattern": `value="([^"]+)"`}},
			},
			{
				"name": "submit",
				"request": map[string]any{
					"method":  "POST",
					"url":     "/login",
					"headers": map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
					"body":    "csrf={{csrf}}&user=alice",
				},
			},
		},
	}
	data, _ := json.MarshalIndent(cfgJSON, "", "  ")
	if err := os.WriteFile(filepath.Join(envDir, "environment.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	env, err := LoadEnvironment(envDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(env.LoginChain) != 2 || env.LoginChain[0].Request.URL != srv.URL+"/login-form" {
		t.Fatalf("relative login_chain URLs not resolved: %+v", env.LoginChain)
	}
	ctx := context.Background()
	up, err := env.Up(ctx)
	if err != nil {
		t.Fatalf("up: %v", err)
	}
	if up.Session == nil || !up.Session.Prepared || len(up.Session.LoginChain) != 2 {
		t.Fatalf("prepared env session lost login recipe: %+v", up.Session)
	}
	if getLogin.Load() != 1 || postLogin.Load() != 1 {
		t.Fatalf("initial login chain calls get:%d post:%d", getLogin.Load(), postLogin.Load())
	}
	cfg, err := env.ConfigFor(up.Session)
	if err != nil {
		t.Fatal(err)
	}
	c := Candidate{
		ID: "env-csrf-xss", Class: "xss", Point: "query:q",
		Request: Request{Method: "GET", URL: "/protected?q=hello"},
		Hint:    map[string]string{"payload": "env-relogin-probe"},
	}
	res, err := New(cfg).Run(ctx, []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("env finding tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	// One forced 401 triggered exactly one re-login; the second positive run
	// and negative control did not need another.
	if getLogin.Load() != 2 || postLogin.Load() != 2 {
		t.Fatalf("want one re-login chain after 401, got get:%d post:%d", getLogin.Load(), postLogin.Load())
	}

	// Warm env reuse should read the cache without logging in again.
	up2, err := env.Up(ctx)
	if err != nil {
		t.Fatalf("second up: %v", err)
	}
	if up2.Session == nil || !up2.Session.Prepared || len(up2.Session.LoginChain) != 2 {
		t.Fatalf("warm env session invalid: %+v", up2.Session)
	}
	if getLogin.Load() != 2 || postLogin.Load() != 2 {
		t.Fatalf("warm env should not log in again, got get:%d post:%d", getLogin.Load(), postLogin.Load())
	}
	if err := env.Down(ctx); err != nil {
		t.Fatal(err)
	}
}
