package pipeline

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFetchCaidoExchanges(t *testing.T) {
	rawReq := "GET /search?q=widget&x=1 HTTP/1.1\r\nHost: example.test:8443\r\nCookie: sid=abc\r\nX-Forwarded-For: 127.0.0.1\r\nAuthorization: Bearer secret\r\n\r\n"
	rawB64 := base64.StdEncoding.EncodeToString([]byte(rawReq))
	var logins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" {
			t.Errorf("path = %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		var body struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
			return
		}
		if strings.Contains(body.Query, "loginAsGuest") {
			logins.Add(1)
			_, _ = w.Write([]byte(`{"data":{"loginAsGuest":{"token":{"accessToken":"guest-token"}}}}`))
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer guest-token" {
			t.Errorf("Authorization = %q", got)
		}
		id, _ := body.Variables["id"].(string)
		if id == "42" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"request": map[string]any{
				"id": "42", "host": "example.test", "port": 8443, "method": "GET",
				"path": "/search", "query": "q=widget&x=1", "isTls": true, "raw": rawB64,
			}}})
			return
		}
		_, _ = w.Write([]byte(`{"data":{"request":null}}`))
	}))
	defer srv.Close()

	reqs, warnings, err := FetchCaidoExchanges(context.Background(), srv.URL, "", []string{"42", "43", "42"})
	if err != nil {
		t.Fatal(err)
	}
	if logins.Load() != 1 {
		t.Errorf("loginAsGuest calls = %d, want 1", logins.Load())
	}
	req, ok := reqs["42"]
	if !ok {
		t.Fatalf("missing exchange 42: %+v", reqs)
	}
	if req.Method != "GET" || req.URL != "https://example.test:8443/search?q=widget&x=1" {
		t.Errorf("request = %+v", req)
	}
	if req.Headers["Cookie"] != "sid=abc" || req.Headers["X-Forwarded-For"] != "127.0.0.1" ||
		req.Headers["Authorization"] != "Bearer secret" {
		t.Errorf("headers = %+v", req.Headers)
	}
	if _, ok := req.Headers["Host"]; ok {
		t.Errorf("Host header should be dropped: %+v", req.Headers)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "43") {
		t.Errorf("warnings = %+v", warnings)
	}

	// Explicit token skips guest login.
	logins.Store(0)
	tokReq := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer pat-token" {
			t.Errorf("Authorization = %q, want Bearer pat-token", got)
		}
		var body struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if strings.Contains(body.Query, "loginAsGuest") {
			t.Error("unexpected guest login with explicit token")
			return
		}
		_, _ = w.Write([]byte(`{"data":{"request":null}}`))
	}))
	defer tokReq.Close()
	if _, _, err := FetchCaidoExchanges(context.Background(), tokReq.URL, "pat-token", []string{"7"}); err != nil {
		t.Fatal(err)
	}
	if logins.Load() != 0 {
		t.Errorf("logins with explicit token = %d", logins.Load())
	}
}

func TestImportStrixRunUsesCaidoExchange(t *testing.T) {
	rawReq := "GET /search?q=widget&keep=1 HTTP/1.1\r\nHost: internal.test\r\nCookie: sid=caido\r\nX-Trace: abc\r\n\r\n"
	rawB64 := base64.StdEncoding.EncodeToString([]byte(rawReq))
	caido := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if strings.Contains(body.Query, "loginAsGuest") {
			_, _ = w.Write([]byte(`{"data":{"loginAsGuest":{"token":{"accessToken":"guest-token"}}}}`))
			return
		}
		id, _ := body.Variables["id"].(string)
		if id != "99" {
			_, _ = w.Write([]byte(`{"data":{"request":null}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"request":{"id":"99","host":"internal.test","port":80,"method":"GET","path":"/search","query":"q=widget&keep=1","isTls":false,"raw":"` + rawB64 + `"}}}`))
	}))
	defer caido.Close()

	dir := t.TempDir()
	findings := `[{
	  "id":"vuln-0001","title":"SQL injection in q parameter","severity":"high","cwe":"CWE-89",
	  "endpoint":"/search?q=widget","method":"GET",
	  "http_exchange_ids":["99"]
	}]`
	if err := os.WriteFile(filepath.Join(dir, "vulnerabilities.json"), []byte(findings), 0o644); err != nil {
		t.Fatal(err)
	}
	imp, err := ImportStrixRun(dir, ImportOptions{
		BaseURL:  "http://127.0.0.1:9000",
		CaidoURL: caido.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(imp.Candidates) != 1 || imp.Captured != 1 {
		t.Fatalf("import = %+v", imp)
	}
	if len(imp.Warnings) != 0 {
		t.Errorf("warnings = %+v", imp.Warnings)
	}
	c := imp.Candidates[0]
	if c.Request.URL != "http://127.0.0.1:9000/search?q=widget&keep=1" || c.Request.Method != "GET" {
		t.Errorf("request = %+v", c.Request)
	}
	if c.Request.Headers["Cookie"] != "sid=caido" || c.Request.Headers["X-Trace"] != "abc" {
		t.Errorf("headers = %+v", c.Request.Headers)
	}
	if c.Point != "query:q" {
		t.Errorf("point = %q", c.Point)
	}

	// Missing exchange warns and falls back to the endpoint skeleton.
	findingsMissing := `[{
	  "id":"vuln-0002","title":"SQL injection in q parameter","severity":"high","cwe":"CWE-89",
	  "endpoint":"/search?q=widget","method":"GET",
	  "http_exchange_ids":["404"]
	}]`
	if err := os.WriteFile(filepath.Join(dir, "vulnerabilities.json"), []byte(findingsMissing), 0o644); err != nil {
		t.Fatal(err)
	}
	imp2, err := ImportStrixRun(dir, ImportOptions{BaseURL: "http://127.0.0.1:9000", CaidoURL: caido.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(imp2.Candidates) != 1 || imp2.Captured != 0 || len(imp2.Warnings) == 0 {
		t.Fatalf("fallback import = %+v", imp2)
	}
}
