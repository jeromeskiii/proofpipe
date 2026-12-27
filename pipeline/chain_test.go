package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSubstituteRequestEncodedAndPlain(t *testing.T) {
	req := Request{
		Method:  "GET",
		URL:     "http://t.test/a?csrf=%7B%7Btoken%7D%7D&x=1",
		Headers: map[string]string{"X-Token": "{{token}}", "X-Auth": "Bearer {{ urlquery:token }}"},
		Body:    "a={{token}}",
	}
	out, err := substituteRequest(req, map[string]string{"token": "a b&c"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.URL, "csrf=a+b%26c") {
		t.Errorf("encoded placeholder not substituted: %s", out.URL)
	}
	if out.Headers["X-Token"] != "a b&c" {
		t.Errorf("header placeholder: %q", out.Headers["X-Token"])
	}
	if !strings.Contains(out.Headers["X-Auth"], "a+b%26c") {
		t.Errorf("urlquery placeholder: %q", out.Headers["X-Auth"])
	}
	if out.Body != "a=a b&c" {
		t.Errorf("body placeholder: %q", out.Body)
	}
	if _, err := substituteRequest(req, map[string]string{}); err == nil {
		t.Fatal("expected unresolved variable error")
	}
}

func TestExtractKinds(t *testing.T) {
	body := `{"data":[{"csrf":"tok-123"}],"count":2}`
	if v, err := extractValue(Extract{Name: "t", Kind: "json", Pattern: "data[0].csrf"}, Response{Body: body}, nil, "http://t.test/"); err != nil || v != "tok-123" {
		t.Errorf("json extract: %q %v", v, err)
	}
	if v, err := extractValue(Extract{Name: "t", Kind: "json", Pattern: "count"}, Response{Body: body}, nil, "http://t.test/"); err != nil || v != "2" {
		t.Errorf("json number extract: %q %v", v, err)
	}
	if v, err := extractValue(Extract{Name: "t", Kind: "header", Pattern: "x-csrf"}, Response{Headers: map[string]string{"X-Csrf": "hdr-1"}}, nil, "http://t.test/"); err != nil || v != "hdr-1" {
		t.Errorf("header extract: %q %v", v, err)
	}
	if v, err := extractValue(Extract{Name: "t", Kind: "regex", Pattern: `name="csrf" value="([^"]+)"`}, Response{Body: `<input name="csrf" value="r-9">`}, nil, "http://t.test/"); err != nil || v != "r-9" {
		t.Errorf("regex extract: %q %v", v, err)
	}
	if _, err := extractValue(Extract{Name: "t", Kind: "regex", Pattern: "nope"}, Response{Body: "x"}, nil, "http://t.test/"); err == nil {
		t.Error("expected regex miss error")
	}
}

func TestMultiStepJSONAndCookieExtract(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/token", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "cookie-abc", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"csrf":"tok-123"}]}`))
	})
	mux.HandleFunc("/submit", func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie("sid")
		if err != nil || ck.Value != "cookie-abc" {
			w.WriteHeader(403)
			_, _ = w.Write([]byte("missing cookie"))
			return
		}
		q := r.URL.Query()
		if q.Get("t") != "tok-123" || q.Get("s") != "cookie-abc" {
			w.WriteHeader(403)
			_, _ = w.Write([]byte("bad token"))
			return
		}
		_, _ = w.Write([]byte("<html><body>" + q.Get("q") + "</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := Candidate{
		ID: "chain-json", Class: "xss", Title: "chain xss", Point: "query:q",
		Hint: map[string]string{"payload": "<svg/onload=alert(1)>"},
		Chain: []Step{
			{
				Name: "get-token",
				Request: Request{
					Method: "GET",
					URL:    srv.URL + "/api/token",
				},
				Extract: []Extract{
					{Name: "token", Kind: "json", Pattern: "data[0].csrf"},
					{Name: "sid", Kind: "cookie", Pattern: "sid"},
				},
			},
			{
				Name: "submit",
				Request: Request{
					Method: "GET",
					URL:    srv.URL + "/submit?t={{token}}&s={{sid}}&q=hello",
				},
			},
		},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 5 * time.Second}).Run(context.Background(), []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	f := res.Findings[0]
	if f.Tier != TierVerified {
		t.Fatalf("want verified chain, got %s (%s)", f.Tier, f.Reason)
	}
	// 2 steps x 3 sequences (pos_1, pos_2, neg_1) = 6 evidence records.
	if len(f.Evidence) != 6 {
		t.Fatalf("want 6 evidence records, got %d", len(f.Evidence))
	}
	for _, ev := range f.Evidence {
		if ev.Sequence == "neg_1" && ev.Step == "submit" {
			if !strings.Contains(ev.Request.URL, "q=hello") {
				t.Errorf("negative control did not restore original query: %s", ev.Request.URL)
			}
		}
		if ev.Sequence != "neg_1" && ev.Step == "submit" {
			if !strings.Contains(ev.Request.URL, "q=%3Csvg%2Fonload%3Dalert%281%29%3E") {
				t.Errorf("positive chain did not carry payload: %s", ev.Request.URL)
			}
		}
	}
}

func TestChainExtractFailureDemotes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("no token here"))
	}))
	defer srv.Close()
	c := Candidate{
		ID: "missing-extract", Class: "xss", Title: "missing extract", Point: "query:q",
		Hint: map[string]string{"payload": "<svg/onload=alert(1)>"},
		Chain: []Step{
			{
				Name:    "one",
				Request: Request{Method: "GET", URL: srv.URL + "/one"},
				Extract: []Extract{{Name: "token", Kind: "regex", Pattern: `csrf=([a-z0-9]+)`}},
			},
			{
				Name:    "two",
				Request: Request{Method: "GET", URL: srv.URL + "/two?token={{token}}&q=hello"},
			},
		},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	f := res.Findings[0]
	if f.Tier != TierCandidate {
		t.Fatalf("want candidate, got %s", f.Tier)
	}
	if !strings.Contains(f.Reason, `extract "token"`) || !strings.Contains(f.Reason, "step 1 (one)") {
		t.Fatalf("reason should identify failing step/extract: %s", f.Reason)
	}
}

func TestCheckStepTargeting(t *testing.T) {
	exec := &chainExecution{
		Evidence: []Evidence{
			{Step: "first", Response: Response{Status: 200, Body: "secret-marker"}},
			{Step: "second", Response: Response{Status: 200, Body: "ok"}},
		},
		Final: Response{Status: 200, Body: "ok"},
	}
	checks := []Check{{Kind: CheckBodyContains, Value: "secret-marker", Step: "first"}}
	if ok, detail := EvalChecks(checks, exec, nil, 0); !ok {
		t.Fatalf("expected step-targeted check to pass: %s", detail)
	}
	checks = []Check{{Kind: CheckBodyContains, Value: "secret-marker", Step: "#2"}}
	if ok, _ := EvalChecks(checks, exec, nil, 0); ok {
		t.Fatalf("expected #2 check to fail, got pass")
	}
	checks = []Check{{Kind: CheckBodyContains, Value: "ok"}}
	if ok, detail := EvalChecks(checks, exec, nil, 0); !ok {
		t.Fatalf("final response check should pass: %s", detail)
	}
}

func TestChainHARAndRawImportVerify(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	target, err := StartDemoTarget(filepath.Join("..", "demo", "vulnapp.py"))
	if err != nil {
		t.Fatal(err)
	}
	defer target.Stop()

	// HAR chain with extraction spec: step 1 exposes the CSRF token, step 2 uses it.
	har := map[string]any{
		"log": map[string]any{
			"entries": []map[string]any{
				{
					"request": map[string]any{
						"method":  "GET",
						"url":     target.BaseURL + "/ticket/form",
						"headers": []map[string]string{{"name": "User-Agent", "value": "HAR/1.0"}},
					},
				},
				{
					"request": map[string]any{
						"method":  "GET",
						"url":     target.BaseURL + "/ticket?id=1&csrf={{token}}",
						"headers": []map[string]string{{"name": "User-Agent", "value": "HAR/1.0"}},
					},
				},
			},
		},
	}
	data, _ := json.Marshal(har)
	cands, err := CandidatesFromHAR(data, ImportOptions{
		Class: "idor", Point: "query:id", OtherID: "2", Marker: "bob-private",
		Chain:    true,
		Extracts: []string{`#1:token=name="csrf" value="([^"]+)"`},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || len(cands[0].Chain) != 2 {
		t.Fatalf("want one 2-step chain candidate, got %+v", cands)
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 5 * time.Second}).Run(context.Background(), cands)
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("HAR chain not verified: %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}

	// Raw multi-request capture separated by ###.
	raw := fmt.Sprintf("GET /ticket/form HTTP/1.1\r\nHost: x\r\n\r\n###\r\nGET /ticket?id=1&csrf={{token}} HTTP/1.1\r\nHost: x\r\n\r\n")
	rc, err := CandidateFromRaw([]byte(raw), target.BaseURL, ImportOptions{
		Class: "idor", Point: "query:id", OtherID: "2", Marker: "bob-private",
		Extracts: []string{`#1:token=name="csrf" value="([^"]+)"`},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rc.Chain) != 2 {
		t.Fatalf("want 2-step raw chain, got %d steps", len(rc.Chain))
	}
	res, err = New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 5 * time.Second}).Run(context.Background(), []Candidate{rc})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("raw chain not verified: %s (%s)", res.Findings[0].Tier, res.Findings[0].Reason)
	}
}

func TestChainFlake(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = w.Write([]byte("tok"))
			return
		}
		n := calls.Add(1)
		if n%2 == 1 {
			_, _ = w.Write([]byte("<svg/onload=alert(1)>"))
			return
		}
		_, _ = w.Write([]byte("clean"))
	}))
	defer srv.Close()
	c := Candidate{
		ID: "chain-flaky", Class: "xss", Title: "chain flaky", Point: "query:q",
		Hint: map[string]string{"payload": "<svg/onload=alert(1)>"},
		Chain: []Step{
			{
				Name:    "token",
				Request: Request{Method: "GET", URL: srv.URL + "/token"},
				Extract: []Extract{{Name: "t", Kind: "regex", Pattern: "tok"}},
			},
			{
				Name:    "echo",
				Request: Request{Method: "GET", URL: srv.URL + "/echo?q=hello&t={{t}}"},
			},
		},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierFlaky {
		t.Fatalf("want flaky, got %s", res.Findings[0].Tier)
	}
}
