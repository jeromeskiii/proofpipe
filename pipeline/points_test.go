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

func TestSetPointJSONAndCookie(t *testing.T) {
	req := Request{
		Method: "POST",
		URL:    "http://example.test/api",
		Headers: map[string]string{
			"Content-Type": "application/json",
			"Cookie":       "sid=abc; theme=dark",
		},
		Body: `{"user":{"id":7,"name":"alice","admin":false},"items":[{"id":1},{"id":2}]}`,
	}

	if got, ok, err := PointValue(req, "json:user.id"); err != nil || !ok || got != "7" {
		t.Fatalf("PointValue json id = %q, %v, %v", got, ok, err)
	}
	out, err := SetPoint(req, "json:user.id", "9", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Body, `"id":9`) {
		t.Fatalf("numeric JSON value type not preserved: %s", out.Body)
	}
	out, err = SetPoint(req, "json:user.id", "7 OR 1=1", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Body, `"id":"7 OR 1=1"`) {
		t.Fatalf("non-numeric JSON value not set as string: %s", out.Body)
	}
	out, err = SetPoint(req, "json:items[1].id", "22", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Body, `{"id":22}`) {
		t.Fatalf("array element not set: %s", out.Body)
	}
	out, err = SetPoint(req, "json:user.extra.flag", "on", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Body, `"extra":{"flag":"on"}`) {
		t.Fatalf("nested JSON path not created: %s", out.Body)
	}
	out, err = SetPoint(req, "json:user.admin", "", true)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out.Body), &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["user"].(map[string]any)["admin"]; ok {
		t.Fatalf("json path not removed: %s", out.Body)
	}
	// Negative control restores original JSON value and type.
	orig, exists, err := PointValue(req, "json:user.id")
	if err != nil || !exists {
		t.Fatal(orig, exists, err)
	}
	neg, err := SetPoint(req, "json:user.id", orig, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(neg.Body, `"id":7`) {
		t.Fatalf("negative control did not restore number: %s", neg.Body)
	}

	if _, ok, err := PointValue(req, "json:user.missing"); err != nil || ok {
		t.Fatalf("missing json path exists=%v err=%v", ok, err)
	}
	if _, err := SetPoint(req, "json:user.id", "1", false); err != nil {
		t.Fatal(err)
	}
	badCT := cloneRequest(req)
	badCT.Headers["Content-Type"] = "text/plain"
	if _, err := SetPoint(badCT, "json:user.id", "1", false); err == nil {
		t.Fatal("expected content-type error for json point")
	}
	badBody := cloneRequest(req)
	badBody.Body = "{"
	if _, err := SetPoint(badBody, "json:user.id", "1", false); err == nil {
		t.Fatal("expected parse error for invalid JSON body")
	}

	if got, ok, err := PointValue(req, "cookie:theme"); err != nil || !ok || got != "dark" {
		t.Fatalf("cookie PointValue = %q %v %v", got, ok, err)
	}
	out, err = SetPoint(req, "cookie:theme", "light", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := headerValue(out.Headers, "Cookie"); got != "sid=abc; theme=light" {
		t.Fatalf("cookie not replaced preserving order: %q", got)
	}
	out, err = SetPoint(req, "cookie:role", "admin", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := headerValue(out.Headers, "Cookie"); got != "sid=abc; theme=dark; role=admin" {
		t.Fatalf("cookie not appended: %q", got)
	}
	out, err = SetPoint(req, "cookie:sid", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := headerValue(out.Headers, "Cookie"); got != "theme=dark" {
		t.Fatalf("cookie not removed: %q", got)
	}
	if _, ok, err := PointValue(req, "cookie:nope"); err != nil || ok {
		t.Fatalf("absent cookie exists=%v err=%v", ok, err)
	}
}

func TestJSONAndHeaderChecks(t *testing.T) {
	resp := Response{
		Headers: map[string]string{"X-Token": "Bearer xyz", "Content-Type": "application/json"},
		Body:    `{"user":{"id":42,"name":"alice"},"items":[{"id":3}]}`,
	}
	cases := []struct {
		ch   Check
		want bool
	}{
		{Check{Kind: CheckHeaderContains, Target: "x-token", Value: "Bearer"}, true},
		{Check{Kind: CheckHeaderEquals, Target: "X-Token", Value: "Bearer xyz"}, true},
		{Check{Kind: CheckHeaderEquals, Target: "X-Token", Value: "Bearer nope"}, false},
		{Check{Kind: CheckHeaderContains, Target: "X-Missing", Value: "x"}, false},
		{Check{Kind: CheckJSONPathEquals, Target: "user.id", Value: "42"}, true},
		{Check{Kind: CheckJSONPathContains, Target: "user.name", Value: "lic"}, true},
		{Check{Kind: CheckJSONPathEquals, Target: "items[0].id", Value: "3"}, true},
		{Check{Kind: CheckJSONPathEquals, Target: "user.id", Value: "41"}, false},
		{Check{Kind: CheckJSONPathContains, Target: "user.missing", Value: "x"}, false},
	}
	for _, tc := range cases {
		ok, detail := tc.ch.Eval(resp, nil, 0)
		if ok != tc.want {
			t.Fatalf("%+v: ok=%v detail=%q want %v", tc.ch, ok, detail, tc.want)
		}
	}
	if ok, _ := (Check{Kind: CheckJSONPathEquals, Target: "user.id", Value: "1"}).Eval(Response{Body: "not json"}, nil, 0); ok {
		t.Fatal("json check passed on non-JSON response")
	}
}

func TestJSONAndCookiePointsPipeline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json":
			if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "bad content type", http.StatusBadRequest)
				return
			}
			var doc map[string]any
			if err := json.NewDecoder(r.Body).Decode(&doc); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			user, _ := doc["user"].(map[string]any)
			name, _ := user["name"].(string)
			if name == "" {
				name = "alice"
			}
			_, _ = w.Write([]byte(name))
		case "/cookie":
			role := "none"
			if c, err := r.Cookie("role"); err == nil {
				role = c.Value
			}
			_, _ = w.Write([]byte("role=" + role))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	outDir := t.TempDir()
	cands := []Candidate{
		{
			ID: "json-xss", Class: "xss", Point: "json:user.name",
			Request: Request{
				Method:  "POST",
				URL:     srv.URL + "/json",
				Headers: map[string]string{"Content-Type": "application/json"},
				Body:    `{"user":{"name":"alice"}}`,
			},
			Hint: map[string]string{"payload": "json-probe-<b>x</b>"},
		},
		{
			ID: "cookie-xss", Class: "xss", Point: "cookie:role",
			Request: Request{
				Method:  "GET",
				URL:     srv.URL + "/cookie",
				Headers: map[string]string{"Cookie": "role=user"},
			},
			Hint: map[string]string{"payload": "cookie-probe-123"},
		},
	}
	res, err := New(Config{Workers: 2, Timeout: 5 * time.Second, OutDir: outDir}).Run(context.Background(), cands)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %d", len(res.Findings))
	}
	for _, f := range res.Findings {
		if f.Tier != TierVerified {
			t.Fatalf("candidate %s tier=%s reason=%s", f.ID, f.Tier, f.Reason)
		}
	}
}

func TestServerStateAssertions(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state.log")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if !strings.Contains(q, "do-not-write") {
			if err := os.WriteFile(stateFile, []byte(q), 0600); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		_, _ = w.Write([]byte(q))
	}))
	defer srv.Close()

	payload := "<svg/onload=alert(1)>"
	c := Candidate{
		ID: "state-xss", Class: "xss", Point: "query:q",
		Request: Request{Method: "GET", URL: srv.URL + "/?q=hello"},
		Hint: map[string]string{
			"state_command": "cat " + stateFile,
			"state_marker":  payload,
		},
	}
	res, err := New(Config{Workers: 1, Timeout: 5 * time.Second, OutDir: t.TempDir()}).Run(context.Background(), []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("state assertion candidate tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}

	// Response lies: it reflects the payload but the server-side state never
	// contains it, so the state assertion must block verification.
	bad := c
	bad.ID = "state-lie"
	bad.Hint = map[string]string{
		"state_command": "cat " + stateFile,
		"state_marker":  "missing-marker",
	}
	res, err = New(Config{Workers: 1, Timeout: 5 * time.Second, OutDir: t.TempDir()}).Run(context.Background(), []Candidate{bad})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier == TierVerified {
		t.Fatalf("expected state assertion failure, got verified")
	}
	if !strings.Contains(res.Findings[0].Reason, "state output does not contain") {
		t.Fatalf("unexpected reason: %s", res.Findings[0].Reason)
	}
}
