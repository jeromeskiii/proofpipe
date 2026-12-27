package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCandidateFromRaw(t *testing.T) {
	raw := "POST /api/search?q=widget HTTP/1.1\r\n" +
		"Host: target.test\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" +
		"Cookie: sid=abc; theme=dark\r\n" +
		"Authorization: Bearer tok\r\n" +
		"Content-Length: 13\r\n" +
		"\r\n" +
		"name=alice&x=1"
	opts := ImportOptions{Class: "sqli", Point: "query:q", Payload: "'", OtherID: "2", Marker: "secret"}
	c, err := CandidateFromRaw([]byte(raw), "https://target.test", opts)
	if err != nil {
		t.Fatal(err)
	}
	if c.Request.Method != "POST" || c.Request.URL != "https://target.test/api/search?q=widget" {
		t.Fatalf("unexpected request: %+v", c.Request)
	}
	if c.Request.Body != "name=alice&x=1" {
		t.Fatalf("body not preserved: %q", c.Request.Body)
	}
	if c.Request.Headers["Cookie"] != "sid=abc; theme=dark" || c.Request.Headers["Authorization"] != "Bearer tok" {
		t.Fatalf("headers not preserved: %+v", c.Request.Headers)
	}
	if _, ok := c.Request.Headers["Content-Length"]; ok {
		t.Fatalf("content-length should be dropped: %+v", c.Request.Headers)
	}
	if c.Hint["payload"] != "'" || c.Hint["other_id"] != "2" || c.Hint["marker"] != "secret" {
		t.Fatalf("hints not mapped: %+v", c.Hint)
	}
	if _, err := CandidateFromRaw([]byte(raw), "", opts); err == nil {
		t.Fatal("expected relative target without base URL to fail")
	}
}

func TestCandidatesFromHARAndVerify(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	target, err := StartDemoTarget(filepath.Join("..", "demo", "vulnapp.py"))
	if err != nil {
		t.Fatal(err)
	}
	defer target.Stop()

	// Simulate a browser/proxy HAR capture of the search request.
	har := map[string]any{
		"log": map[string]any{
			"entries": []map[string]any{
				{
					"request": map[string]any{
						"method": "GET",
						"url":    target.BaseURL + "/search?q=widget",
						"headers": []map[string]string{
							{"name": ":authority", "value": "127.0.0.1"},
							{"name": "Host", "value": "127.0.0.1"},
							{"name": "User-Agent", "value": "BrowserHarness/1.0"},
							{"name": "Cookie", "value": "sid=captured"},
							{"name": "Content-Length", "value": "0"},
						},
					},
				},
				{
					"request": map[string]any{
						"method": "GET",
						"url":    target.BaseURL + "/health",
					},
				},
			},
		},
	}
	data, _ := json.Marshal(har)
	cands, err := CandidatesFromHAR(data, ImportOptions{
		Class: "sqli", Point: "query:q", URLSubstr: "/search", Payload: "'",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 {
		t.Fatalf("want 1 matched candidate, got %d", len(cands))
	}
	if _, ok := cands[0].Request.Headers["Host"]; ok {
		t.Errorf("Host header should be dropped")
	}
	if cands[0].Request.Headers["Cookie"] != "sid=captured" {
		t.Errorf("captured cookie header missing")
	}

	res, err := New(Config{OutDir: t.TempDir(), Workers: 2, Timeout: 5 * time.Second}).Run(context.Background(), cands)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Tier != TierVerified {
		t.Fatalf("expected imported candidate verified, got %+v", res.Findings)
	}
}

func TestSessionBootstrapAndApply(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "sekret", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "role", Value: "admin", Path: "/"})
		_, _ = w.Write([]byte("welcome"))
	})
	mux.HandleFunc("/protected/echo", func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie("sid")
		if err != nil || ck.Value != "sekret" || r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("X-Env") != "prod" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte("Forbidden"))
			return
		}
		_, _ = w.Write([]byte("<html><body>" + r.URL.Query().Get("q") + "</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Without a session the protected endpoint is unauthorized.
	base := Candidate{
		ID: "echo", Class: "xss", Title: "echo xss", Point: "query:q",
		Request: Request{Method: "GET", URL: srv.URL + "/protected/echo?q=hello"},
		Hint:    map[string]string{"payload": "<svg/onload=alert(1)>"},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []Candidate{base})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierCandidate {
		t.Fatalf("want unauthenticated candidate, got %s", res.Findings[0].Tier)
	}

	// With login bootstrap + default headers + cookies the proof verifies.
	sess := &Session{
		Headers: map[string]string{
			"Authorization": "Bearer tok",
			"X-Env":         "prod",
			"Cookie":        "existing=1",
		},
		Login: &Request{
			Method:  "POST",
			URL:     srv.URL + "/login",
			Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			Body:    "user=alice&pass=secret",
		},
	}
	res, err = New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second, Session: sess}).Run(context.Background(), []Candidate{base})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("want verified with session, got %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	applied := sess.Apply(base.Request)
	cookie := applied.Headers["Cookie"]
	for _, want := range []string{"existing=1", "sid=sekret", "role=admin"} {
		if !strings.Contains(cookie, want) {
			t.Errorf("cookie header %q missing %s", cookie, want)
		}
	}
	if applied.Headers["Authorization"] != "Bearer tok" || applied.Headers["X-Env"] != "prod" {
		t.Errorf("session headers not applied: %+v", applied.Headers)
	}
	// Captured request headers win over session defaults.
	custom := base.Request
	custom.Headers = map[string]string{"Authorization": "Bearer captured"}
	if got := sess.Apply(custom).Headers["Authorization"]; got != "Bearer captured" {
		t.Errorf("request override lost: %q", got)
	}
}

func TestScopeGuard(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte("<svg/onload=alert(1)>"))
	}))
	defer srv.Close()
	c := Candidate{
		ID: "scoped", Class: "xss", Title: "scoped", Point: "query:q",
		Request: Request{Method: "GET", URL: srv.URL + "/?q=hello"},
	}
	res, err := New(Config{
		OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second,
		AllowedHosts: []string{"target.test", "*.target.test"},
	}).Run(context.Background(), []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierCandidate || !strings.Contains(res.Findings[0].Reason, "out of scope") {
		t.Fatalf("expected out-of-scope demotion, got %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	if calls != 0 {
		t.Fatalf("out-of-scope request should not be sent, calls=%d", calls)
	}

	host, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	if !hostAllowed(host+":"+port, host, []string{"127.0.0.1"}) {
		t.Fatal("exact hostname should be allowed")
	}
	if !hostAllowed("api.target.test", "api.target.test", []string{"*.target.test"}) {
		t.Fatal("wildcard subdomain should be allowed")
	}
	if hostAllowed("target.test", "target.test", []string{"*.target.test"}) {
		t.Fatal("wildcard should not match apex")
	}
}

func TestNewHTTPClientInsecure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	secure, err := NewHTTPClient(false, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secure.Get(srv.URL); err == nil {
		t.Fatal("expected TLS verification failure against self-signed server")
	}
	insecure, err := NewHTTPClient(true, "")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := insecure.Get(srv.URL)
	if err != nil {
		t.Fatalf("insecure client failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("want 200, got %d", resp.StatusCode)
	}
}
