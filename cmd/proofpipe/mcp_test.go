package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func rpcLine(t *testing.T, id any, method string, params any) string {
	t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

func decodeLines(t *testing.T, out string) []map[string]any {
	t.Helper()
	var msgs []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad response line %q: %v", line, err)
		}
		msgs = append(msgs, m)
	}
	return msgs
}

func toolText(t *testing.T, msg map[string]any) string {
	t.Helper()
	res, ok := msg["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result: %+v", msg)
	}
	content, ok := res["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("missing content: %+v", res)
	}
	item := content[0].(map[string]any)
	if isErr, _ := res["isError"].(bool); isErr {
		t.Fatalf("tool error: %v", item["text"])
	}
	return item["text"].(string)
}

func TestMCPVerifyAndReplay(t *testing.T) {
	var vulnerable atomic.Bool
	vulnerable.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if vulnerable.Load() && strings.Contains(q, "mcp-probe") {
			_, _ = w.Write([]byte(q))
			return
		}
		_, _ = w.Write([]byte("clean"))
	}))
	defer srv.Close()

	runDir := t.TempDir()
	replayDir := t.TempDir()
	var input bytes.Buffer
	input.WriteString(rpcLine(t, 1, "initialize", map[string]any{"protocolVersion": "2024-11-05"}))
	input.WriteString(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	input.WriteString(rpcLine(t, 2, "tools/list", map[string]any{}))
	input.WriteString(rpcLine(t, 3, "tools/call", map[string]any{
		"name": "verify_candidate",
		"arguments": map[string]any{
			"class": "xss", "point": "query:q", "url": srv.URL + "/greet?q=hi",
			"hint": map[string]string{"payload": "mcp-probe"},
			"out":  runDir, "workers": 1, "timeout": "2s",
		},
	}))
	input.WriteString(rpcLine(t, 4, "tools/call", map[string]any{
		"name": "list_contracts", "arguments": map[string]any{},
	}))

	var out bytes.Buffer
	if err := serveMCP(context.Background(), &input, &out); err != nil {
		t.Fatal(err)
	}
	msgs := decodeLines(t, out.String())
	if len(msgs) != 4 {
		t.Fatalf("want 4 responses (notification silent), got %d: %s", len(msgs), out.String())
	}
	initRes := msgs[0]["result"].(map[string]any)
	if initRes["protocolVersion"] != "2024-11-05" {
		t.Errorf("protocolVersion = %v", initRes["protocolVersion"])
	}
	tools := msgs[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 5 {
		t.Fatalf("want 5 tools, got %d", len(tools))
	}
	verifyText := toolText(t, msgs[2])
	var verifyRes struct {
		Verified bool   `json:"verified"`
		Tier     string `json:"tier"`
		Finding  struct {
			ID   string `json:"id"`
			Tier string `json:"tier"`
		} `json:"finding"`
	}
	if err := json.Unmarshal([]byte(verifyText), &verifyRes); err != nil {
		t.Fatal(err)
	}
	if !verifyRes.Verified || verifyRes.Tier != "verified" || verifyRes.Finding.Tier != "verified" {
		t.Fatalf("verify result = %s", verifyText)
	}
	contracts := toolText(t, msgs[3])
	if !strings.Contains(contracts, `"sqli"`) || !strings.Contains(contracts, `"verified"`) {
		t.Errorf("contracts output missing classes/tiers: %s", contracts)
	}

	// Recipes written by verify_candidate in runDir can now be replayed.
	vulnerable.Store(false)
	replayReq := rpcLine(t, 5, "tools/call", map[string]any{
		"name": "replay_recipes",
		"arguments": map[string]any{
			"recipes": runDir, "out": replayDir, "workers": 1, "timeout": "2s",
		},
	})
	var replayOut bytes.Buffer
	if err := serveMCP(context.Background(), strings.NewReader(replayReq), &replayOut); err != nil {
		t.Fatal(err)
	}
	replayMsgs := decodeLines(t, replayOut.String())
	replayText := toolText(t, replayMsgs[0])
	var replayRes struct {
		AllFixed bool `json:"all_fixed"`
		Fixed    int  `json:"fixed"`
		Total    int  `json:"total"`
	}
	if err := json.Unmarshal([]byte(replayText), &replayRes); err != nil {
		t.Fatal(err)
	}
	if !replayRes.AllFixed || replayRes.Fixed != 1 || replayRes.Total != 1 {
		t.Fatalf("replay result = %s", replayText)
	}

	// Unknown tool returns a JSON-RPC error.
	bad := rpcLine(t, 6, "tools/call", map[string]any{"name": "nope"})
	var badOut bytes.Buffer
	if err := serveMCP(context.Background(), strings.NewReader(bad), &badOut); err != nil {
		t.Fatal(err)
	}
	badMsgs := decodeLines(t, badOut.String())
	if badMsgs[0]["error"] == nil {
		t.Fatalf("want error for unknown tool: %+v", badMsgs[0])
	}
}

func TestMCPImportStrix(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir+"/vulnerabilities.json", `[{"id":"vuln-0001","title":"SQL injection in search","severity":"high","endpoint":"/search?q=x","finding_class":"dynamic"}]`)
	req := rpcLine(t, 1, "tools/call", map[string]any{
		"name": "import_strix",
		"arguments": map[string]any{
			"run": dir, "base_url": "https://target.test",
		},
	})
	var out bytes.Buffer
	if err := serveMCP(context.Background(), strings.NewReader(req), &out); err != nil {
		t.Fatal(err)
	}
	text := toolText(t, decodeLines(t, out.String())[0])
	var res struct {
		Candidates []struct {
			ID      string `json:"id"`
			Class   string `json:"class"`
			Point   string `json:"point"`
			Request struct {
				URL string `json:"url"`
			} `json:"request"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(text), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Candidates) != 1 || res.Candidates[0].Class != "sqli" ||
		res.Candidates[0].Point != "query:q" ||
		res.Candidates[0].Request.URL != "https://target.test/search?q=x" {
		t.Fatalf("import result = %s", text)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMCPVerifyCompact(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "compact-probe") {
			_, _ = w.Write([]byte(q))
			return
		}
		_, _ = w.Write([]byte("clean"))
	}))
	defer srv.Close()
	req := rpcLine(t, 1, "tools/call", map[string]any{
		"name": "verify_candidate",
		"arguments": map[string]any{
			"class": "xss", "point": "query:q", "url": srv.URL + "/greet?q=hi",
			"hint": map[string]string{"payload": "compact-probe"}, "compact": true,
			"out": t.TempDir(), "workers": 1, "timeout": "2s",
		},
	})
	var out bytes.Buffer
	if err := serveMCP(context.Background(), strings.NewReader(req), &out); err != nil {
		t.Fatal(err)
	}
	text := toolText(t, decodeLines(t, out.String())[0])
	var res map[string]any
	if err := json.Unmarshal([]byte(text), &res); err != nil {
		t.Fatal(err)
	}
	if res["verified"] != true {
		t.Fatalf("verified = %v", res["verified"])
	}
	finding := res["finding"].(map[string]any)
	if _, ok := finding["evidence"]; ok {
		t.Errorf("compact finding should omit evidence: %s", text)
	}
	if _, ok := finding["positive_checks"]; ok {
		t.Errorf("compact finding should omit checks: %s", text)
	}
	if recipes, ok := res["recipes"].([]any); ok {
		for _, r := range recipes {
			if _, hasCand := r.(map[string]any)["candidate"]; hasCand {
				t.Errorf("compact recipe should omit candidate: %s", text)
			}
		}
	}
}

func TestMCPVerifySandboxHostMappedAndCached(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "sandbox-probe") {
			_, _ = w.Write([]byte(q))
			return
		}
		_, _ = w.Write([]byte("clean"))
	}))
	defer srv.Close()
	hostURL := strings.Replace(srv.URL, "127.0.0.1", "host.docker.internal", 1) + "/greet?q=hi"
	outDir := t.TempDir()
	call := func(id int, target string) map[string]any {
		req := rpcLine(t, id, "tools/call", map[string]any{
			"name": "verify_candidate",
			"arguments": map[string]any{
				"class": "xss", "point": "query:q", "url": target,
				"hint": map[string]string{"payload": "sandbox-probe"},
				"out":  outDir, "workers": 1, "timeout": "2s",
			},
		})
		var out bytes.Buffer
		if err := serveMCP(context.Background(), strings.NewReader(req), &out); err != nil {
			t.Fatal(err)
		}
		return decodeLines(t, out.String())[0]
	}
	first := call(1, hostURL)
	var res1 struct {
		Verified bool   `json:"verified"`
		Cached   bool   `json:"cached"`
		Tier     string `json:"tier"`
	}
	if err := json.Unmarshal([]byte(toolText(t, first)), &res1); err != nil {
		t.Fatal(err)
	}
	if !res1.Verified || res1.Tier != "verified" || res1.Cached {
		t.Fatalf("first sandbox-host verify = %+v", res1)
	}
	afterFirst := hits.Load()
	if afterFirst == 0 {
		t.Fatal("expected HTTP hits for first verify")
	}
	// Same normalized candidate, now spelled with 127.0.0.1: cache hit.
	second := call(2, strings.Replace(hostURL, "host.docker.internal", "127.0.0.1", 1))
	var res2 struct {
		Verified bool   `json:"verified"`
		Cached   bool   `json:"cached"`
		Tier     string `json:"tier"`
	}
	if err := json.Unmarshal([]byte(toolText(t, second)), &res2); err != nil {
		t.Fatal(err)
	}
	if !res2.Verified || res2.Tier != "verified" || !res2.Cached {
		t.Fatalf("second verify = %+v, want cached verified", res2)
	}
	if hits.Load() != afterFirst {
		t.Fatalf("cache hit made HTTP requests: hits %d -> %d", afterFirst, hits.Load())
	}
}
