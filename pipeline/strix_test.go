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

func TestImportStrixRun(t *testing.T) {
	dir := t.TempDir()
	findings := `[
  {
    "id": "vuln-0001",
    "title": "Reflected XSS in greeting page",
    "severity": "High",
    "cwe": "CWE-79",
    "endpoint": "GET /greet?name=alice",
    "method": "",
    "finding_class": "dynamic"
  },
  {
    "id": "vuln-0002",
    "title": "SQL injection in item search",
    "severity": "high",
    "description": "The q parameter is concatenated into SQL.",
    "endpoint": "/search?q=widget",
    "finding_class": "dynamic"
  },
  {
    "id": "vuln-0003",
    "title": "CVE-2026-144304 in certifi",
    "severity": "high",
    "finding_class": "dependency_cve"
  },
  {
    "id": "vuln-0004",
    "title": "SSTI in preview",
    "severity": "medium",
    "cwe": "CWE-1336",
    "poc_script_code": "curl -X POST 'https://target.test/preview?tpl=hi' -d 'x=1'",
    "finding_class": "dynamic"
  }
]`
	if err := os.WriteFile(filepath.Join(dir, "vulnerabilities.json"), []byte(findings), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ImportStrixRun(dir, ImportOptions{BaseURL: "http://127.0.0.1:8080"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings != 4 {
		t.Fatalf("Findings = %d, want 4", res.Findings)
	}
	if len(res.Candidates) != 3 {
		t.Fatalf("want 3 candidates, got %d (skipped=%+v)", len(res.Candidates), res.Skipped)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].FindingID != "vuln-0003" {
		t.Fatalf("skipped = %+v, want dependency finding skipped", res.Skipped)
	}
	byID := map[string]Candidate{}
	for _, c := range res.Candidates {
		byID[c.ID] = c
	}
	xss, ok := byID["strix-vuln-0001"]
	if !ok {
		t.Fatalf("missing xss candidate: %+v", res.Candidates)
	}
	if xss.Class != "xss" || xss.Point != "query:name" || xss.Request.Method != "GET" ||
		xss.Request.URL != "http://127.0.0.1:8080/greet?name=alice" || xss.Severity != "high" {
		t.Errorf("xss candidate = %+v", xss)
	}
	sqli, ok := byID["strix-vuln-0002"]
	if !ok {
		t.Fatalf("missing sqli candidate: %+v", res.Candidates)
	}
	if sqli.Class != "sqli" || sqli.Point != "query:q" || sqli.Request.URL != "http://127.0.0.1:8080/search?q=widget" {
		t.Errorf("sqli candidate = %+v", sqli)
	}
	ssti, ok := byID["strix-vuln-0004"]
	if !ok {
		t.Fatalf("missing ssti candidate: %+v", res.Candidates)
	}
	if ssti.Class != "ssti" || ssti.Request.Method != "POST" ||
		ssti.Request.URL != "http://127.0.0.1:8080/preview?tpl=hi" || ssti.Point != "query:tpl" ||
		ssti.Request.Body != "x=1" {
		t.Errorf("ssti candidate = %+v", ssti)
	}

	// Overrides apply to every finding.
	override, err := ImportStrixRun(dir, ImportOptions{Class: "sqli", Point: "query:q", BaseURL: "https://x.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range override.Candidates {
		if c.Class != "sqli" || c.Point != "query:q" {
			t.Errorf("override ignored: %+v", c)
		}
	}
}

func TestImportStrixRunVerifiesAgainstDemoStyleTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "strix-probe") {
			_, _ = w.Write([]byte(q))
			return
		}
		_, _ = w.Write([]byte("clean"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	findings := `[{"id":"vuln-0001","title":"Reflected XSS","severity":"medium","cwe":"CWE-79","endpoint":"/greet?q=hi","finding_class":"dynamic"}]`
	if err := os.WriteFile(filepath.Join(dir, "vulnerabilities.json"), []byte(findings), 0o644); err != nil {
		t.Fatal(err)
	}
	imp, err := ImportStrixRun(dir, ImportOptions{BaseURL: srv.URL, Payload: "strix-probe"})
	if err != nil {
		t.Fatal(err)
	}
	if len(imp.Candidates) != 1 {
		t.Fatalf("want 1 candidate, got %+v", imp)
	}
	if got := imp.Candidates[0].Hint["payload"]; got != "strix-probe" {
		t.Fatalf("payload hint = %q", got)
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), imp.Candidates)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Tier != TierVerified {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestStrixPoCRequestExtraction(t *testing.T) {
	cases := []struct {
		name    string
		finding StrixFinding
		wantURL string
		wantM   string
		wantPt  string
		header  string
		body    string
	}{
		{
			name: "curl",
			finding: StrixFinding{
				ID: "v1", Title: "XSS", CWE: "CWE-79",
				PoCScriptCode: "curl -X POST 'https://target.test/search?q=1' \\\n  -H 'Authorization: Bearer abc' \\\n  -H 'Content-Type: application/json' \\\n  -d '{\"a\":1}'",
			},
			wantURL: "https://target.test/search?q=1", wantM: "POST", wantPt: "query:q", header: "Authorization", body: `{"a":1}`,
		},
		{
			name: "fetch",
			finding: StrixFinding{
				ID: "v2", Title: "XSS", CWE: "CWE-79",
				PoCScriptCode: "fetch('https://target.test/api/x?q=2', {\n  method: 'POST',\n  headers: {'X-Test': 'yes'},\n  body: JSON.stringify({agent_id: '1'})\n});",
			},
			wantURL: "https://target.test/api/x?q=2", wantM: "POST", wantPt: "query:q", header: "X-Test", body: "{agent_id: '1'}",
		},
		{
			name: "requests",
			finding: StrixFinding{
				ID: "v3", Title: "XSS", CWE: "CWE-79",
				PoCScriptCode: "import requests\nr = requests.post(\"https://target.test/login\", json={\"user\": \"a\"}, headers={\"X-A\": \"b\"})",
			},
			wantURL: "https://target.test/login", wantM: "POST", wantPt: "body", header: "X-A", body: `{"user": "a"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data, err := json.Marshal([]StrixFinding{tc.finding})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "vulnerabilities.json"), data, 0o644); err != nil {
				t.Fatal(err)
			}
			imp, err := ImportStrixRun(dir, ImportOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(imp.Candidates) != 1 {
				t.Fatalf("want 1 candidate, got %+v", imp)
			}
			c := imp.Candidates[0]
			if c.Request.URL != tc.wantURL || c.Request.Method != tc.wantM || c.Point != tc.wantPt {
				t.Fatalf("candidate = %+v, want url=%s method=%s point=%s", c, tc.wantURL, tc.wantM, tc.wantPt)
			}
			if c.Request.Headers[tc.header] == "" {
				t.Errorf("missing header %s in %+v", tc.header, c.Request.Headers)
			}
			if c.Request.Body != tc.body {
				t.Errorf("body = %q, want %q", c.Request.Body, tc.body)
			}
			if imp.Captured != 1 {
				t.Errorf("Captured = %d, want 1", imp.Captured)
			}
		})
	}
}

func TestStrixPoCMergesIntoEndpoint(t *testing.T) {
	dir := t.TempDir()
	findings := `[{
	  "id": "v1", "title": "XSS", "cwe": "CWE-79",
	  "endpoint": "/search?q=1",
	  "poc_script_code": "curl -X POST 'https://target.test/search?q=1' -H 'X-From-Poc: yes' -d 'a=1'"
	}]`
	if err := os.WriteFile(filepath.Join(dir, "vulnerabilities.json"), []byte(findings), 0o644); err != nil {
		t.Fatal(err)
	}
	imp, err := ImportStrixRun(dir, ImportOptions{BaseURL: "https://staging.test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(imp.Candidates) != 1 {
		t.Fatalf("want 1 candidate, got %+v", imp)
	}
	c := imp.Candidates[0]
	if c.Request.Method != "POST" || c.Request.URL != "https://staging.test/search?q=1" ||
		c.Request.Headers["X-From-Poc"] != "yes" || c.Request.Body != "a=1" {
		t.Fatalf("candidate = %+v", c.Request)
	}
	if imp.Captured != 1 {
		t.Errorf("Captured = %d, want 1", imp.Captured)
	}
}

func TestStrixHARJoin(t *testing.T) {
	dir := t.TempDir()
	findings := `[{
	  "id": "v1", "title": "CSRF on steer", "cwe": "CWE-79",
	  "endpoint": "POST /api/agents/steer", "method": "POST"
	}]`
	if err := os.WriteFile(filepath.Join(dir, "vulnerabilities.json"), []byte(findings), 0o644); err != nil {
		t.Fatal(err)
	}
	har := `{"log":{"entries":[
	  {"request":{"method":"GET","url":"https://target.test/unrelated","headers":[]}},
	  {"request":{"method":"POST","url":"https://captured.test/api/agents/steer","headers":[
	    {"name":"Cookie","value":"sid=abc"},
	    {"name":"Content-Type","value":"text/plain"},
	    {"name":"Host","value":"captured.test"}
	  ],"postData":{"text":"{\"agent_id\":\"1\"}","mimeType":"text/plain"}}}
	]}}`
	harPath := filepath.Join(dir, "traffic.har")
	if err := os.WriteFile(harPath, []byte(har), 0o644); err != nil {
		t.Fatal(err)
	}
	imp, err := ImportStrixRun(dir, ImportOptions{HARPath: harPath, Class: "xss"})
	if err != nil {
		t.Fatal(err)
	}
	if len(imp.Candidates) != 1 {
		t.Fatalf("want 1 candidate, got %+v", imp)
	}
	c := imp.Candidates[0]
	if c.Request.URL != "https://captured.test/api/agents/steer" || c.Request.Method != "POST" ||
		c.Request.Headers["Cookie"] != "sid=abc" || c.Request.Body != `{"agent_id":"1"}` || c.Point != "body" {
		t.Fatalf("candidate = %+v", c)
	}
	if imp.Captured != 1 {
		t.Errorf("Captured = %d, want 1", imp.Captured)
	}
}

func TestStrixPointInferenceFromText(t *testing.T) {
	dir := t.TempDir()
	findings := `[
	  {"id":"v1","title":"SQL injection in GET /search q parameter allows full database read","severity":"high","cwe":"CWE-89","endpoint":"/search","method":"GET"},
	  {"id":"v2","title":"Unauthenticated Admin Access via Spoofed X-Forwarded-For Header","severity":"medium","cwe":"CWE-290","endpoint":"/admin","method":"GET"}
	]`
	if err := os.WriteFile(filepath.Join(dir, "vulnerabilities.json"), []byte(findings), 0o644); err != nil {
		t.Fatal(err)
	}
	imp, err := ImportStrixRun(dir, ImportOptions{BaseURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(imp.Candidates) != 2 {
		t.Fatalf("want 2 candidates, got %+v (skipped=%+v)", imp.Candidates, imp.Skipped)
	}
	byID := map[string]Candidate{}
	for _, c := range imp.Candidates {
		byID[c.ID] = c
	}
	if got := byID["strix-v1"].Point; got != "query:q" {
		t.Errorf("sqli point = %q, want query:q", got)
	}
	if got := byID["strix-v2"].Point; got != "header:X-Forwarded-For" {
		t.Errorf("auth_bypass point = %q, want header:X-Forwarded-For", got)
	}
}
