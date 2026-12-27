package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEvidenceRedaction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "sid=res-cookie-secret; Path=/")
		w.Header().Set("X-Visible", "visible-value")
		_, _ = w.Write([]byte("q=" + r.URL.Query().Get("q") + " body-secret env-secret-val"))
	}))
	defer srv.Close()

	outDir := t.TempDir()
	cand := Candidate{
		ID: "redact-xss", Class: "xss", Point: "query:q",
		Request: Request{
			Method: "GET",
			URL:    srv.URL + "/?q=hello",
			Headers: map[string]string{
				"Authorization": "Bearer topsecret",
				"Cookie":        "sid=req-cookie-secret",
				"X-Visible":     "visible-value",
			},
		},
		Hint: map[string]string{"payload": "redact-probe"},
	}
	res, err := New(Config{
		OutDir: outDir, Workers: 1, Timeout: 3 * time.Second,
		Secrets: []string{"body-secret", "env-secret-val"},
	}).Run(context.Background(), []Candidate{cand})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	ev := res.Findings[0].Evidence[0]
	if ev.Request.Headers["Authorization"] != "[REDACTED]" || ev.Request.Headers["Cookie"] != "[REDACTED]" {
		t.Fatalf("request sensitive headers not redacted: %+v", ev.Request.Headers)
	}
	if ev.Request.Headers["X-Visible"] != "visible-value" {
		t.Fatalf("non-sensitive header changed: %+v", ev.Request.Headers)
	}
	if ev.Response.Headers["Set-Cookie"] != "[REDACTED]" || ev.Response.Headers["X-Visible"] != "visible-value" {
		t.Fatalf("response headers not redacted correctly: %+v", ev.Response.Headers)
	}
	if strings.Contains(ev.Response.Body, "body-secret") || strings.Contains(ev.Response.Body, "env-secret-val") {
		t.Fatalf("secret remained in response body: %s", ev.Response.Body)
	}
	if !strings.Contains(ev.Response.Body, "redact-probe") || !strings.Contains(ev.Response.Body, "[REDACTED]") {
		t.Fatalf("redaction damaged payload or missing marker: %s", ev.Response.Body)
	}
	raw, err := os.ReadFile(filepath.Join(outDir, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"topsecret", "req-cookie-secret", "res-cookie-secret", "body-secret", "env-secret-val"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("findings.json leaked %q: %s", leak, raw)
		}
	}
	// The raw result returned by Run is redacted too.
	rawRes, _ := json.Marshal(res.Findings)
	if strings.Contains(string(rawRes), "topsecret") {
		t.Errorf("RunResult findings leaked secret")
	}

	// Opt-out preserves raw evidence.
	noRedactDir := t.TempDir()
	res, err = New(Config{OutDir: noRedactDir, Workers: 1, Timeout: 3 * time.Second, NoRedact: true}).Run(context.Background(), []Candidate{cand})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Findings[0].Evidence[0].Request.Headers["Authorization"]; got != "Bearer topsecret" {
		t.Fatalf("NoRedact should preserve headers, got %q", got)
	}
}
