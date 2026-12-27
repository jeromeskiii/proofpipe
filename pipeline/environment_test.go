package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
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

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func writeEnvFile(t *testing.T, dir string, doc map[string]any) {
	t.Helper()
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "environment.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEnvironmentLifecycleAndRestore(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	demoScript, err := filepath.Abs(filepath.Join("..", "demo", "vulnapp.py"))
	if err != nil {
		t.Fatal(err)
	}
	port := freeTCPPort(t)
	envDir := t.TempDir()
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	writeEnvFile(t, envDir, map[string]any{
		"name":           "demo-env",
		"base_url":       baseURL,
		"health_url":     baseURL + "/health",
		"health_timeout": "10s",
		"hooks": map[string]any{
			"setup":    map[string]any{"command": "echo setup >> hooks.log"},
			"start":    map[string]any{"command": fmt.Sprintf("python3 -u %s --port %d", demoScript, port)},
			"snapshot": map[string]any{"command": "echo snapshot >> hooks.log"},
			"restore":  map[string]any{"command": "echo restore >> hooks.log"},
			"teardown": map[string]any{"command": "echo teardown >> hooks.log"},
		},
	})

	env, err := LoadEnvironment(envDir)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("127.0.0.1:%d", port); len(env.AllowedHosts) != 1 || env.AllowedHosts[0] != want {
		t.Fatalf("default allowed hosts should come from base_url host:port (%s): %v", want, env.AllowedHosts)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	downed := false
	defer func() {
		if !downed {
			_ = env.Down(context.Background())
		}
	}()

	up, err := env.Up(ctx)
	if err != nil {
		t.Fatalf("env up: %v", err)
	}
	if up.AlreadyUp || !up.StartedByUs || up.PID <= 0 {
		t.Fatalf("expected cold start, got %+v", up)
	}
	if up.Session == nil {
		t.Fatal("expected session from Up")
	}

	// Target is reachable while up.
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(baseURL + "/health")
	if err != nil {
		t.Fatalf("health check: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("health status %d", resp.StatusCode)
	}

	// Setup and snapshot hooks ran, in order.
	logData, err := os.ReadFile(filepath.Join(envDir, "hooks.log"))
	if err != nil {
		t.Fatal(err)
	}
	hooksLog := string(logData)
	if !strings.Contains(hooksLog, "setup") || !strings.Contains(hooksLog, "snapshot") {
		t.Fatalf("expected setup + snapshot hooks, got %q", hooksLog)
	}
	if strings.Index(hooksLog, "setup") > strings.Index(hooksLog, "snapshot") {
		t.Fatalf("setup should run before snapshot: %q", hooksLog)
	}

	// Relative candidate URL resolves through the environment base URL, and
	// the restore hook runs before each of the 3 chain attempts.
	cands := []Candidate{{
		ID: "env-sqli", Class: "sqli", Title: "env sqli", Stack: "python-sqlite",
		Point:   "query:q",
		Request: Request{Method: "GET", URL: "/search?q=widget"},
		Hint:    map[string]string{"payload": "'"},
	}}
	cfg, err := env.ConfigFor(up.Session)
	if err != nil {
		t.Fatal(err)
	}
	cfg.OutDir = filepath.Join(envDir, "runs", "test-run")
	res, err := New(cfg).Run(ctx, cands)
	if err != nil {
		t.Fatalf("pipeline run: %v", err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("expected verified, got %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	for _, ev := range res.Findings[0].Evidence {
		if !strings.HasPrefix(ev.Request.URL, baseURL+"/search") {
			t.Errorf("relative URL not resolved via base_url: %s", ev.Request.URL)
		}
	}
	logData, _ = os.ReadFile(filepath.Join(envDir, "hooks.log"))
	if got := strings.Count(string(logData), "restore"); got != 3 {
		t.Fatalf("want restore hook called 3 times (2 positive + 1 control), got %d: %q", got, string(logData))
	}

	// Recipes are stored in the env dir, not the run dir.
	recipeData, err := os.ReadFile(filepath.Join(envDir, "recipes.json"))
	if err != nil {
		t.Fatalf("env recipes.json missing: %v", err)
	}
	var recipes []Recipe
	if err := json.Unmarshal(recipeData, &recipes); err != nil || len(recipes) != 1 {
		t.Fatalf("want 1 recipe in env dir, got %v (err %v)", recipes, err)
	}

	st, err := env.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Healthy || st.Status != "up" || st.Recipes != 1 || st.Runs != 1 {
		t.Fatalf("unexpected env status while up: %+v", st)
	}

	// Down stops the started target, runs teardown, and kills health.
	if err := env.Down(ctx); err != nil {
		t.Fatalf("env down: %v", err)
	}
	downed = true
	st, err = env.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy || st.Status != "down" || st.PID != 0 {
		t.Fatalf("expected down + unhealthy, got %+v", st)
	}
	resp, err = client.Get(baseURL + "/health")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("target still responding after env down")
	}
	logData, _ = os.ReadFile(filepath.Join(envDir, "hooks.log"))
	if got := strings.Count(string(logData), "teardown"); got != 1 {
		t.Fatalf("want 1 teardown hook, got %d", got)
	}
}

func TestEnvironmentSessionCache(t *testing.T) {
	var loginCalls atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		loginCalls.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok", Path: "/"})
		_, _ = w.Write([]byte("welcome"))
	})
	mux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie("sid")
		if err != nil || ck.Value != "ok" || r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte("Forbidden"))
			return
		}
		_, _ = w.Write([]byte("<html><body>" + r.URL.Query().Get("q") + "</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	envDir := t.TempDir()
	writeEnvFile(t, envDir, map[string]any{
		"name":     "cached-env",
		"base_url": srv.URL,
		"headers":  map[string]string{"Authorization": "Bearer tok"},
		"login": map[string]any{
			"method":  "POST",
			"url":     "/login",
			"headers": map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			"body":    "user=alice&pass=secret",
		},
		"session_ttl": "1h",
	})
	env, err := LoadEnvironment(envDir)
	if err != nil {
		t.Fatal(err)
	}
	if env.Login == nil || env.Login.URL != srv.URL+"/login" {
		t.Fatalf("relative login URL not resolved: %+v", env.Login)
	}
	ctx := context.Background()

	up, err := env.Up(ctx)
	if err != nil {
		t.Fatalf("up: %v", err)
	}
	if loginCalls.Load() != 1 {
		t.Fatalf("want 1 login on first up, got %d", loginCalls.Load())
	}
	if up.Session == nil || up.Session.Cookies["sid"] != "ok" || up.Session.Login == nil || !up.Session.Prepared {
		t.Fatalf("unexpected prepared session: %+v", up.Session)
	}
	// The cache must contain harvested cookies only, never login credentials,
	// and must be owner-readable only.
	sessData, err := os.ReadFile(filepath.Join(envDir, "session.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sessData), "secret") || strings.Contains(string(sessData), `"login"`) {
		t.Fatalf("session cache leaked login credentials: %s", sessData)
	}
	sessInfo, err := os.Stat(filepath.Join(envDir, "session.json"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := sessInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("session cache mode = %o, want 600", perm)
	}
	st, err := env.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.SessionCached || st.SessionUpdatedAt == "" {
		t.Fatalf("expected cached session: %+v", st)
	}

	// Session cache proves the request works without logging in again.
	cands := []Candidate{{
		ID: "cached-xss", Class: "xss", Title: "cached xss", Point: "query:q",
		Request: Request{Method: "GET", URL: "/protected?q=hello"},
		Hint:    map[string]string{"payload": "<svg/onload=alert(1)>"},
	}}
	cfg, err := env.ConfigFor(up.Session)
	if err != nil {
		t.Fatal(err)
	}
	cfg.OutDir = filepath.Join(envDir, "runs", "cached")
	res, err := New(cfg).Run(ctx, cands)
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("expected verified with cached session, got %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	if loginCalls.Load() != 1 {
		t.Fatalf("pipeline should reuse prepared session, login calls=%d", loginCalls.Load())
	}

	// Second Up reuses the cache.
	up2, err := env.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if loginCalls.Load() != 1 {
		t.Fatalf("want cached session reuse on second up, login calls=%d", loginCalls.Load())
	}
	if up2.Session == nil || up2.Session.Cookies["sid"] != "ok" {
		t.Fatalf("second up missing cached cookie: %+v", up2.Session)
	}

	// Expire the cache: Up should log in again and refresh it.
	var cached Session
	data, err := os.ReadFile(filepath.Join(envDir, "session.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &cached); err != nil {
		t.Fatal(err)
	}
	cached.UpdatedAt = time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	data, _ = json.MarshalIndent(&cached, "", "  ")
	if err := os.WriteFile(filepath.Join(envDir, "session.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	up3, err := env.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if loginCalls.Load() != 2 {
		t.Fatalf("want re-login after cache expiry, login calls=%d", loginCalls.Load())
	}
	if up3.Session == nil || up3.Session.Cookies["sid"] != "ok" || up3.Session.Login == nil || !up3.Session.Prepared {
		t.Fatalf("re-login session invalid: %+v", up3.Session)
	}

	// Down clears the cache so a future target instance never gets stale cookies.
	if err := env.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(envDir, "session.json")); !os.IsNotExist(err) {
		t.Fatalf("session cache should be removed by Down, err=%v", err)
	}
	up4, err := env.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if loginCalls.Load() != 3 {
		t.Fatalf("want re-login after Down cleared cache, login calls=%d", loginCalls.Load())
	}
	if up4.Session == nil || up4.Session.Cookies["sid"] != "ok" {
		t.Fatalf("post-down session invalid: %+v", up4.Session)
	}
}

func TestEnvironmentStartFailureIncludesLogTail(t *testing.T) {
	port := freeTCPPort(t)
	envDir := t.TempDir()
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	writeEnvFile(t, envDir, map[string]any{
		"name":           "broken-env",
		"base_url":       baseURL,
		"health_url":     baseURL + "/health",
		"health_timeout": "300ms",
		"hooks": map[string]any{
			"start": map[string]any{"command": "echo boom >&2; exit 1"},
		},
	})
	env, err := LoadEnvironment(envDir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.Up(context.Background())
	if err == nil {
		t.Fatal("expected start failure")
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Fatalf("error should include target.log tail: %v", err)
	}
	st := env.readState()
	if st.Status == "up" {
		t.Fatalf("failed start should not leave state up: %+v", st)
	}
}

func TestEnvironmentSecretInterpolationAndStateRunner(t *testing.T) {
	const (
		baseEnv   = "PROOFPIPE_TEST_BASE_URL"
		tokenEnv  = "PROOFPIPE_TEST_TOKEN"
		passEnv   = "PROOFPIPE_TEST_PASS"
		cookieEnv = "PROOFPIPE_TEST_COOKIE"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			_, _ = w.Write([]byte("ok"))
		case "/login":
			if r.Header.Get("Authorization") != "Bearer tok123" {
				http.Error(w, "missing auth", http.StatusUnauthorized)
				return
			}
			_ = r.ParseForm()
			if r.Form.Get("user") != "alice" || r.Form.Get("pass") != "p@ss" {
				http.Error(w, "bad credentials", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "good", Path: "/"})
			_, _ = w.Write([]byte("ok"))
		case "/protected":
			ck, err := r.Cookie("sid")
			static, serr := r.Cookie("static")
			if err != nil || ck.Value != "good" || serr != nil || static.Value != "ckval" ||
				r.Header.Get("Authorization") != "Bearer tok123" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("protected:" + r.URL.Query().Get("q")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv(baseEnv, srv.URL)
	t.Setenv(tokenEnv, "tok123")
	t.Setenv(passEnv, "p@ss")
	t.Setenv(cookieEnv, "ckval")

	envDir := t.TempDir()
	cfg := map[string]any{
		"name":       "secret-env",
		"base_url":   "${" + baseEnv + "}",
		"health_url": "/health",
		"headers":    map[string]string{"Authorization": "Bearer ${" + tokenEnv + "}"},
		"cookies":    map[string]string{"static": "${" + cookieEnv + "}"},
		"login": map[string]any{
			"method":  "POST",
			"url":     "/login",
			"headers": map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			"body":    "user=alice&pass=${" + passEnv + "}",
		},
		"hooks": map[string]any{
			"snapshot": map[string]any{
				"command": "true",
				"env":     map[string]string{"SECRET": "${" + tokenEnv + "}"},
			},
		},
	}
	data, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(filepath.Join(envDir, "environment.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	env, err := LoadEnvironment(envDir)
	if err != nil {
		t.Fatal(err)
	}
	if env.BaseURL != srv.URL || env.Headers["Authorization"] != "Bearer tok123" ||
		env.Cookies["static"] != "ckval" || env.Login.Body != "user=alice&pass=p@ss" ||
		env.Login.URL != srv.URL+"/login" || env.Hooks.Snapshot.Env["SECRET"] != "tok123" {
		t.Fatalf("secrets not expanded: %+v", env)
	}

	ctx := context.Background()
	up, err := env.Up(ctx)
	if err != nil {
		t.Fatalf("up: %v", err)
	}
	if up.Session == nil || up.Session.Cookies["sid"] != "good" {
		t.Fatalf("login with expanded secrets failed: %+v", up.Session)
	}
	cfgOut, err := env.ConfigFor(up.Session)
	if err != nil {
		t.Fatal(err)
	}
	if cfgOut.StateRunner == nil {
		t.Fatal("environment config missing state runner")
	}
	foundSecret := false
	for _, v := range cfgOut.Secrets {
		if v == "tok123" {
			foundSecret = true
		}
	}
	if !foundSecret {
		t.Fatalf("environment config did not carry interpolated secrets: %v", cfgOut.Secrets)
	}
	cfgOut.OutDir = t.TempDir()
	out, err := cfgOut.StateRunner(ctx, `printf '%s|' "$PROOFPIPE_ENV_NAME"; test -f environment.json && printf 'in-env-dir'`)
	if err != nil {
		t.Fatal(err)
	}
	if out != "secret-env|in-env-dir" {
		t.Fatalf("state runner env/dir = %q", out)
	}

	c := Candidate{
		ID: "secret-env-xss", Class: "xss", Point: "query:q",
		Request: Request{Method: "GET", URL: "/protected?q=hello"},
		Hint:    map[string]string{"payload": "secret-probe"},
	}
	res, err := New(cfgOut).Run(ctx, []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	findingsData, err := os.ReadFile(filepath.Join(cfgOut.OutDir, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"tok123", "p@ss", "ckval"} {
		if strings.Contains(string(findingsData), secret) {
			t.Errorf("findings.json leaked interpolated secret %q", secret)
		}
	}
	if err := env.Down(ctx); err != nil {
		t.Fatal(err)
	}

	// A missing referenced secret fails loudly at load time.
	const missingEnv = "PROOFPIPE_TEST_MISSING_SECRET_9F3"
	if old, ok := os.LookupEnv(missingEnv); ok {
		os.Unsetenv(missingEnv)
		defer os.Setenv(missingEnv, old)
	}
	badDir := t.TempDir()
	bad := map[string]any{
		"name":     "missing-secret",
		"base_url": "http://127.0.0.1:1",
		"headers":  map[string]string{"X-Token": "${" + missingEnv + "}"},
	}
	data, _ = json.MarshalIndent(bad, "", "  ")
	if err := os.WriteFile(filepath.Join(badDir, "environment.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEnvironment(badDir); err == nil || !strings.Contains(err.Error(), "unset variable ${"+missingEnv+"}") {
		t.Fatalf("want missing secret error, got %v", err)
	}
}
