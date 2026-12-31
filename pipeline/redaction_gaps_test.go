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
	"testing"
	"time"
)

func TestRedactionFindingSummaryAndChecks(t *testing.T) {
	const secret = "synthetic-summary-token"
	f := Finding{
		Reason:         "request failed: https://example.invalid/?token=" + secret,
		Payload:        "value=" + secret,
		PositiveChecks: []Check{{Value: secret, Ignore: []string{secret}, Command: "echo " + secret}},
		NegativeChecks: []Check{{Value: secret}},
	}
	redactFinding(&f, []string{secret})
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatal("finding summary or checks retained a known secret")
	}
	if !strings.Contains(f.Reason, "[REDACTED]") || f.Payload != "value=[REDACTED]" {
		t.Fatal("finding lost context or did not mask the payload")
	}
}

func TestRedactionPreservesUnrelatedContext(t *testing.T) {
	f := Finding{Reason: "timeout after 1s", Payload: "public-value", Evidence: []Evidence{{
		Request: Request{URL: "https://example.invalid/?page=2", Headers: map[string]string{
			"Authorization": "Bearer synthetic-header-secret", "X-Visible": "public-context",
		}},
	}}}
	redactFinding(&f, []string{"unrelated-secret"})
	if f.Reason != "timeout after 1s" || f.Payload != "public-value" || f.Evidence[0].Request.URL != "https://example.invalid/?page=2" {
		t.Fatal("redaction changed unrelated context")
	}
	if f.Evidence[0].Request.Headers["Authorization"] != "[REDACTED]" || f.Evidence[0].Request.Headers["X-Visible"] != "public-context" {
		t.Fatal("sensitive and non-sensitive headers were not treated separately")
	}
}

func TestRedactionLiteralUserinfoRetainsNoRawEscapeSpellings(t *testing.T) {
	const raw = "https://synthetic%2fuser:synthetic%2fpass@example.invalid/?token=synthetic%2ftoken"
	f := Finding{Reason: "failed: " + raw, Evidence: []Evidence{{Request: Request{URL: raw}}}}
	redactFinding(&f, nil)
	for _, remaining := range []string{"synthetic%2fuser", "synthetic%2fpass", "synthetic%2ftoken"} {
		if strings.Contains(f.Reason, remaining) || strings.Contains(f.Evidence[0].Request.URL, remaining) {
			t.Fatal("captured URL credential spelling was not redacted")
		}
	}
}

func TestRedactionNetworkErrorFindingPersistence(t *testing.T) {
	const secret = "synthetic-network-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("closed server unexpectedly received a request")
	}))
	srv.Close()
	p := New(Config{Timeout: time.Second})
	req := Request{URL: srv.URL + "/?token=" + secret}
	resp, err := p.replayWithClient(context.Background(), srv.Client(), req)
	if err == nil || !strings.Contains(err.Error(), secret) {
		t.Fatal("test did not reproduce a URL-bearing network error")
	}
	f := Finding{Reason: "request failed: " + err.Error(), Evidence: []Evidence{{Request: req, Response: resp}}}
	// Literal sensitive URL fields should be protected even without Config.Secrets.
	redactFinding(&f, nil)
	dir := t.TempDir()
	if err := (&Store{Dir: dir}).WriteJSON("findings.json", []Finding{f}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.Reason, secret) || strings.Contains(string(data), secret) {
		t.Fatal("network error leaked a URL token in returned or persisted findings")
	}
	if !strings.Contains(f.Reason, "request failed:") {
		t.Fatal("redaction discarded diagnostic context")
	}
}

func TestRedactionSecretEncodingVariants(t *testing.T) {
	for _, secret := range []string{"synthetic secret/+@", "xy"} {
		t.Run(secret, func(t *testing.T) {
			for _, spelling := range []string{secret, url.QueryEscape(secret), url.PathEscape(secret)} {
				f := Finding{Reason: "failed: " + spelling, Payload: spelling}
				redactFinding(&f, []string{secret})
				if f.Reason != "failed: [REDACTED]" || f.Payload != "[REDACTED]" {
					t.Fatal("known secret spelling was not masked")
				}
			}
		})
	}
}

func TestRedactionCollectsEveryEnvironmentURLField(t *testing.T) {
	for _, field := range []string{"base_url", "health_url", "proxy", "user_agent", "callback_url"} {
		t.Run(field, func(t *testing.T) {
			const secret = "synthetic-field-secret"
			t.Setenv("PROOFPIPE_REDACTION_FIELD", secret)
			doc := map[string]any{"base_url": "https://example.invalid"}
			doc[field] = "https://example.invalid/${PROOFPIPE_REDACTION_FIELD}"
			dir := t.TempDir()
			writeEnvFile(t, dir, doc)
			e, err := LoadEnvironment(dir)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := e.ConfigFor(nil)
			if err != nil {
				t.Fatal(err)
			}
			f := Finding{Reason: "failed: " + secret, Payload: secret}
			redactFinding(&f, cfg.Secrets)
			if strings.Contains(f.Reason, secret) || strings.Contains(f.Payload, secret) {
				t.Fatal("expanded field secret did not reach finding redaction")
			}
		})
	}
}

func TestRedactionCollectsLiteralURLCredentials(t *testing.T) {
	for _, field := range []string{"base_url", "health_url", "proxy", "callback_url"} {
		t.Run(field, func(t *testing.T) {
			const username, password, token = "syntheticuser", "syntheticpass", "syntheticproxy-token"
			dir := t.TempDir()
			doc := map[string]any{"base_url": "https://example.invalid"}
			doc[field] = "https://" + username + ":" + password + "@example.invalid/?token=" + token
			writeEnvFile(t, dir, doc)
			e, err := LoadEnvironment(dir)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := e.ConfigFor(nil)
			if err != nil {
				t.Fatal(err)
			}
			f := Finding{Reason: username + ":" + password + " " + token}
			redactFinding(&f, cfg.Secrets)
			for _, secret := range []string{username, password, token} {
				if strings.Contains(f.Reason, secret) {
					t.Fatal("literal URL credential was not collected")
				}
			}
		})
	}
}
