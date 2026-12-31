package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"proofpipe/pipeline"
)

var mcpServerVersion = pipeline.Version

// runMCP serves the proofpipe Model Context Protocol server over stdio.
func runMCP(args []string) error {
	_ = args
	return serveMCP(context.Background(), os.Stdin, os.Stdout)
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func serveMCP(ctx context.Context, r io.Reader, w io.Writer) error {
	reader := bufio.NewReaderSize(r, 1<<20)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for {
		line, err := reader.ReadBytes('\n')
		trimmed := strings.TrimSpace(string(line))
		if trimmed != "" {
			var req rpcRequest
			if uerr := json.Unmarshal([]byte(trimmed), &req); uerr != nil {
				resp := rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "parse error: " + uerr.Error()}}
				_ = enc.Encode(resp)
			} else if resp := handleRPC(ctx, req); resp != nil {
				if werr := enc.Encode(resp); werr != nil {
					return werr
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func isNotification(req rpcRequest) bool {
	id := strings.TrimSpace(string(req.ID))
	return id == "" || id == "null"
}

func handleRPC(ctx context.Context, req rpcRequest) *rpcResponse {
	resp := func(result any) *rpcResponse {
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result}
	}
	fail := func(code int, msg string) *rpcResponse {
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: code, Message: msg}}
	}
	switch req.Method {
	case "notifications/initialized", "notifications/cancelled", "notifications/progress":
		return nil
	case "initialize":
		protocol := "2024-11-05"
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &p) == nil && p.ProtocolVersion != "" {
			protocol = p.ProtocolVersion
		}
		return resp(map[string]any{
			"protocolVersion": protocol,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "proofpipe", "version": mcpServerVersion},
		})
	case "ping":
		return resp(map[string]any{})
	case "tools/list":
		return resp(map[string]any{"tools": mcpToolDefs()})
	case "tools/call":
		return handleToolCall(ctx, req)
	case "resources/list":
		return resp(map[string]any{"resources": []any{}})
	case "prompts/list":
		return resp(map[string]any{"prompts": []any{}})
	default:
		if isNotification(req) {
			return nil
		}
		return fail(-32601, "method not found: "+req.Method)
	}
}

func mcpToolDefs() []map[string]any {
	common := map[string]any{
		"base_url":  map[string]any{"type": "string", "description": "Base URL for relative request URLs"},
		"session":   map[string]any{"description": "Session JSON: a file path string or an inline session object (headers, cookies, login/login_chain, sessions)"},
		"scope":     map[string]any{"description": "Allowed hosts: array of strings or comma-separated string"},
		"env":       map[string]any{"type": "string", "description": "Per-target environment directory or environment.json"},
		"workers":   map[string]any{"type": "integer", "description": "Parallel verifier workers (default 4, or env workers)"},
		"timeout":   map[string]any{"type": "string", "description": "Per-request timeout, e.g. 10s"},
		"insecure":  map[string]any{"type": "boolean", "description": "Skip TLS verification"},
		"proxy":     map[string]any{"type": "string", "description": "HTTP proxy URL for replays"},
		"no_redact": map[string]any{"type": "boolean", "description": "Keep raw headers/secrets in stored evidence"},
		"out":       map[string]any{"type": "string", "description": "Output run directory"},
	}
	props := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range extra {
			out[k] = v
		}
		for k, v := range common {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
		return out
	}
	candProps := map[string]any{
		"candidate": map[string]any{"type": "object", "description": "proofpipe candidate: class, point, request{method,url,headers,body} or chain, hint, title, severity, stack, session, target_step, check_step"},
		"class":     map[string]any{"type": "string", "description": "Vulnerability class: sqli, xss, ssrf, idor, auth_bypass, rce, stored_xss, ssti, xxe, nosqli, authz"},
		"point":     map[string]any{"type": "string", "description": "Injection point: query:<name>, header:<name>, cookie:<name>, body, body:<field>, json:<path>, path"},
		"url":       map[string]any{"type": "string", "description": "Request URL (shorthand when candidate is not provided)"},
		"method":    map[string]any{"type": "string", "description": "HTTP method (default GET)"},
		"headers":   map[string]any{"type": "object", "description": "Request headers (shorthand)"},
		"body":      map[string]any{"type": "string", "description": "Request body (shorthand)"},
		"hint":      map[string]any{"type": "object", "description": "Contract hints, e.g. payload, marker, other_id, technique, dialect, delay_ms, state_command"},
		"title":     map[string]any{"type": "string"},
		"severity":  map[string]any{"type": "string"},
		"stack":     map[string]any{"type": "string", "description": "Tech stack label for recipes"},
		"compact":   map[string]any{"type": "boolean", "description": "Return findings without evidence/checks and recipes without candidates (smaller responses for agents)"},
	}
	batchProps := map[string]any{
		"candidates": map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "Array of proofpipe candidates"},
	}
	for k, v := range candProps {
		if k != "candidate" {
			batchProps[k] = v
		}
	}
	replayProps := props(map[string]any{
		"recipes": map[string]any{"type": "string", "description": "recipes.json file or directory containing it (run dir or env dir)"},
		"target":  map[string]any{"type": "string", "description": "Rewrite stored proof URLs to this scheme://host[/path] before replay"},
	})
	strixProps := props(map[string]any{
		"run":         map[string]any{"type": "string", "description": "Strix run directory or vulnerabilities.json"},
		"class":       map[string]any{"type": "string", "description": "Override inferred class for every finding"},
		"point":       map[string]any{"type": "string", "description": "Override inferred injection point for every finding"},
		"payload":     map[string]any{"type": "string"},
		"marker":      map[string]any{"type": "string"},
		"other_id":    map[string]any{"type": "string", "description": "hint.other_id for idor"},
		"technique":   map[string]any{"type": "string", "description": "sqli technique: error, boolean, time"},
		"dialect":     map[string]any{"type": "string"},
		"delay_ms":    map[string]any{"type": "string"},
		"stack":       map[string]any{"type": "string"},
		"severity":    map[string]any{"type": "string"},
		"url_substr":  map[string]any{"type": "string", "description": "Only import findings whose endpoint contains this"},
		"har":         map[string]any{"type": "string", "description": "Captured traffic HAR whose matching requests replace skeleton endpoints (method, headers, body preserved)"},
		"caido_url":   map[string]any{"type": "string", "description": "Caido instance URL for fetching http_exchange_ids from findings"},
		"caido_token": map[string]any{"type": "string", "description": "Caido bearer token (optional; guest login when empty)"},
	})
	return []map[string]any{
		{
			"name":        "verify_candidate",
			"description": "Verify one candidate web finding with proofpipe: replays the positive PoC twice plus a negative control and returns a tiered finding (verified, flaky, reproduced, candidate) with evidence. Use this to prove a finding is real before reporting it.",
			"inputSchema": map[string]any{"type": "object", "properties": props(candProps)},
		},
		{
			"name":        "verify_candidates",
			"description": "Verify several candidate web findings at once. Returns tiered findings, evidence, and funnel metrics.",
			"inputSchema": map[string]any{"type": "object", "properties": props(batchProps), "required": []string{"candidates"}},
		},
		{
			"name":        "replay_recipes",
			"description": "Re-run previously verified proofs from recipes.json against the current or new build target. Reports which findings are fixed and which still reproduce (open/reproduced/flaky).",
			"inputSchema": map[string]any{"type": "object", "properties": replayProps},
		},
		{
			"name":        "import_strix",
			"description": "Convert a Strix run (vulnerabilities.json) into proofpipe candidates, inferring class from CWE/title and injection point from the endpoint query string. Returns candidates plus skipped findings with reasons.",
			"inputSchema": map[string]any{"type": "object", "properties": strixProps, "required": []string{"run"}},
		},
		{
			"name":        "list_contracts",
			"description": "List the built-in proof contracts (vulnerability classes), their notes, and supported declarative check kinds.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
	}
}

func handleToolCall(ctx context.Context, req rpcRequest) *rpcResponse {
	fail := func(code int, msg string) *rpcResponse {
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: code, Message: msg}}
	}
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return fail(-32602, "invalid params: "+err.Error())
	}
	if params.Name == "" {
		return fail(-32602, "missing tool name")
	}
	argsJSON := params.Arguments
	if len(argsJSON) == 0 || strings.TrimSpace(string(argsJSON)) == "null" {
		argsJSON = json.RawMessage("{}")
	}
	var result any
	var err error
	switch params.Name {
	case "verify_candidate":
		result, err = toolVerify(ctx, argsJSON, false)
	case "verify_candidates":
		result, err = toolVerify(ctx, argsJSON, true)
	case "replay_recipes":
		result, err = toolReplay(ctx, argsJSON)
	case "import_strix":
		result, err = toolImportStrix(argsJSON)
	case "list_contracts":
		result, err = toolListContracts()
	default:
		return fail(-32602, "unknown tool: "+params.Name)
	}
	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  toolContent(result, err),
	}
}

func toolContent(result any, err error) map[string]any {
	if err != nil {
		return map[string]any{
			"content": []map[string]any{{"type": "text", "text": "error: " + err.Error()}},
			"isError": true,
		}
	}
	data, merr := json.MarshalIndent(result, "", "  ")
	if merr != nil {
		return map[string]any{
			"content": []map[string]any{{"type": "text", "text": "error: " + merr.Error()}},
			"isError": true,
		}
	}
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(data)}},
		"isError": false,
	}
}

type mcpRunArgs struct {
	BaseURL  string          `json:"base_url"`
	Session  json.RawMessage `json:"session"`
	Scope    json.RawMessage `json:"scope"`
	Env      string          `json:"env"`
	Workers  int             `json:"workers"`
	Timeout  string          `json:"timeout"`
	Insecure bool            `json:"insecure"`
	Proxy    string          `json:"proxy"`
	NoRedact bool            `json:"no_redact"`
	Out      string          `json:"out"`
}

type mcpVerifyArgs struct {
	mcpRunArgs
	Candidate  *pipeline.Candidate  `json:"candidate"`
	Candidates []pipeline.Candidate `json:"candidates"`
	Class      string               `json:"class"`
	Point      string               `json:"point"`
	URL        string               `json:"url"`
	Method     string               `json:"method"`
	Headers    map[string]string    `json:"headers"`
	Body       string               `json:"body"`
	Hint       map[string]string    `json:"hint"`
	Title      string               `json:"title"`
	Severity   string               `json:"severity"`
	Stack      string               `json:"stack"`
	Compact    bool                 `json:"compact"`
}

func parseSessionArg(raw json.RawMessage) (*pipeline.Session, string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, "", nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var path string
		if err := json.Unmarshal(raw, &path); err != nil {
			return nil, "", fmt.Errorf("parse session path: %w", err)
		}
		return nil, path, nil
	}
	var s pipeline.Session
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, "", fmt.Errorf("parse session object: %w", err)
	}
	return &s, "", nil
}

func parseScopeArg(raw json.RawMessage) ([]string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []string
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("parse scope: %w", err)
		}
		return list, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("parse scope: %w", err)
	}
	var out []string
	for _, h := range strings.Split(s, ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out, nil
}

func parseTimeoutArg(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 10 * time.Second, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid timeout %q: %w", s, err)
	}
	if d <= 0 {
		return 10 * time.Second, nil
	}
	return d, nil
}

// mcpPipelineConfig builds a pipeline config for one MCP tool call, either
// bound to a per-target environment or standalone.
func mcpPipelineConfig(ctx context.Context, args mcpRunArgs) (pipeline.Config, func(), error) {
	sessObj, sessPath, err := parseSessionArg(args.Session)
	if err != nil {
		return pipeline.Config{}, nil, err
	}
	scope, err := parseScopeArg(args.Scope)
	if err != nil {
		return pipeline.Config{}, nil, err
	}
	timeout, err := parseTimeoutArg(args.Timeout)
	if err != nil {
		return pipeline.Config{}, nil, err
	}
	if args.Env != "" {
		opts := verifyOpts{
			envPath:     args.Env,
			sessionPath: sessPath,
			workers:     args.Workers,
			timeout:     timeout,
			insecure:    args.Insecure,
			proxy:       args.Proxy,
			noRedact:    args.NoRedact,
			out:         args.Out,
			allowed:     scope,
		}
		cfg, _, cleanup, err := upEnv(ctx, opts)
		if err != nil {
			return pipeline.Config{}, nil, err
		}
		if sessObj != nil {
			cfg.Session = pipeline.MergeSessions(cfg.Session, sessObj)
		}
		return cfg, cleanup, nil
	}
	var session *pipeline.Session
	if sessPath != "" {
		session, err = pipeline.LoadSession(sessPath)
		if err != nil {
			return pipeline.Config{}, nil, err
		}
	}
	if sessObj != nil {
		session = pipeline.MergeSessions(session, sessObj)
	}
	client, err := pipeline.NewHTTPClient(args.Insecure, args.Proxy)
	if err != nil {
		return pipeline.Config{}, nil, err
	}
	workers := args.Workers
	if workers <= 0 {
		workers = 4
	}
	out := args.Out
	if out == "" {
		out = filepath.Join("runs", "mcp", pipeline.NewRunID())
	}
	cfg := pipeline.Config{
		OutDir:         out,
		Workers:        workers,
		Timeout:        timeout,
		Client:         client,
		Session:        session,
		BaseURL:        args.BaseURL,
		AllowedHosts:   scope,
		CallbackListen: "127.0.0.1:0",
		NoRedact:       args.NoRedact,
	}
	return cfg, func() {}, nil
}

func toolVerify(ctx context.Context, raw json.RawMessage, batch bool) (any, error) {
	var args mcpVerifyArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("parse arguments: %w", err)
	}
	var candidates []pipeline.Candidate
	switch {
	case batch:
		if len(args.Candidates) == 0 {
			return nil, fmt.Errorf("candidates is required")
		}
		candidates = args.Candidates
	case args.Candidate != nil:
		candidates = []pipeline.Candidate{*args.Candidate}
	default:
		if strings.TrimSpace(args.Class) == "" || strings.TrimSpace(args.Point) == "" || strings.TrimSpace(args.URL) == "" {
			return nil, fmt.Errorf("provide candidate, or class + point + url")
		}
		method := strings.ToUpper(strings.TrimSpace(args.Method))
		if method == "" {
			method = "GET"
		}
		c := pipeline.Candidate{
			ID:       "mcp-candidate",
			Class:    args.Class,
			Title:    args.Title,
			Severity: args.Severity,
			Stack:    args.Stack,
			Point:    args.Point,
			Request: pipeline.Request{
				Method:  method,
				URL:     args.URL,
				Headers: args.Headers,
				Body:    args.Body,
			},
			Hint: args.Hint,
		}
		candidates = []pipeline.Candidate{c}
	}
	// Strix runs in a Docker sandbox and reports host.docker.internal URLs;
	// proofpipe runs on the host, so map those to 127.0.0.1 before replay.
	mapped := false
	for i := range candidates {
		if pipeline.MapSandboxHosts(&candidates[i]) {
			mapped = true
		}
	}
	cfg, cleanup, err := mcpPipelineConfig(ctx, args.mcpRunArgs)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	if mapped {
		cfg.AllowedHosts = allowLoopbackForSandbox(cfg.AllowedHosts)
	}
	key, err := mcpVerifyCacheKey(candidates, args)
	if err != nil {
		return nil, err
	}
	if cached, ok := mcpCacheGet(key); ok {
		out := cached
		out.Cached = true
		return finalizeVerifyResult(out, args.Compact), nil
	}
	res, err := pipeline.New(cfg).Run(ctx, candidates)
	if err != nil {
		return nil, err
	}
	out := mcpVerifyResult{
		Verified: len(res.Findings) > 0,
		Findings: res.Findings,
		RunDir:   res.OutDir,
		Recipes:  res.Recipes,
		Metrics:  res.Metrics,
	}
	for _, f := range res.Findings {
		if f.Tier != pipeline.TierVerified {
			out.Verified = false
		}
	}
	if len(res.Findings) == 1 {
		f := res.Findings[0]
		out.Finding = &f
		out.Tier = f.Tier
	}
	mcpCachePut(key, out)
	return finalizeVerifyResult(out, args.Compact), nil
}

type mcpVerifyResult struct {
	Verified bool               `json:"verified"`
	Finding  *pipeline.Finding  `json:"finding,omitempty"`
	Findings []pipeline.Finding `json:"findings"`
	Tier     pipeline.Tier      `json:"tier,omitempty"`
	RunDir   string             `json:"run_dir"`
	Recipes  []pipeline.Recipe  `json:"recipes,omitempty"`
	Metrics  pipeline.Metrics   `json:"metrics"`
	Cached   bool               `json:"cached,omitempty"`
}

// finalizeVerifyResult applies the compact projection to a copy of a result.
func finalizeVerifyResult(in mcpVerifyResult, compact bool) mcpVerifyResult {
	out := in
	if !compact {
		return out
	}
	out.Findings = compactFindings(in.Findings)
	out.Recipes = compactRecipes(in.Recipes)
	if in.Finding != nil {
		f := in.Finding
		if len(out.Findings) == 1 {
			f = &out.Findings[0]
		}
		out.Finding = f
	}
	return out
}

// allowLoopbackForSandbox adds 127.0.0.1 to an allowlist that permitted
// host.docker.internal, so the mapped request stays in scope.
func allowLoopbackForSandbox(allowed []string) []string {
	if len(allowed) == 0 {
		return allowed
	}
	hasSandbox := false
	hasLoopback := false
	for _, h := range allowed {
		if strings.EqualFold(strings.TrimSpace(h), "host.docker.internal") {
			hasSandbox = true
		}
		host := h
		if i := strings.IndexByte(host, ':'); i >= 0 {
			host = host[:i]
		}
		if strings.TrimSpace(host) == "127.0.0.1" {
			hasLoopback = true
		}
	}
	if !hasSandbox || hasLoopback {
		return allowed
	}
	return append(append([]string(nil), allowed...), "127.0.0.1")
}

var mcpVerifyCache = struct {
	mu sync.Mutex
	m  map[string]mcpVerifyResult
}{m: map[string]mcpVerifyResult{}}

func mcpCacheGet(key string) (mcpVerifyResult, bool) {
	mcpVerifyCache.mu.Lock()
	defer mcpVerifyCache.mu.Unlock()
	v, ok := mcpVerifyCache.m[key]
	return v, ok
}

func mcpCachePut(key string, v mcpVerifyResult) {
	mcpVerifyCache.mu.Lock()
	defer mcpVerifyCache.mu.Unlock()
	mcpVerifyCache.m[key] = v
}

// mcpVerifyCacheKey fingerprints a verify call after candidate normalization,
// so retries that only differ by host.docker.internal vs 127.0.0.1 share a
// result instead of re-running the pipeline.
func mcpVerifyCacheKey(candidates []pipeline.Candidate, args mcpVerifyArgs) (string, error) {
	payload := struct {
		Candidates []pipeline.Candidate `json:"candidates"`
		BaseURL    string               `json:"base_url"`
		Session    string               `json:"session"`
		Scope      string               `json:"scope"`
		Env        string               `json:"env"`
		Workers    int                  `json:"workers"`
		Timeout    string               `json:"timeout"`
		Insecure   bool                 `json:"insecure"`
		Proxy      string               `json:"proxy"`
		NoRedact   bool                 `json:"no_redact"`
		Out        string               `json:"out"`
	}{
		Candidates: candidates,
		BaseURL:    args.BaseURL,
		Session:    compactJSONRaw(args.Session),
		Scope:      compactJSONRaw(args.Scope),
		Env:        args.Env,
		Workers:    args.Workers,
		Timeout:    args.Timeout,
		Insecure:   args.Insecure,
		Proxy:      args.Proxy,
		NoRedact:   args.NoRedact,
		Out:        args.Out,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum), nil
}

func compactJSONRaw(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return strings.TrimSpace(string(raw))
	}
	data, err := json.Marshal(v)
	if err != nil {
		return strings.TrimSpace(string(raw))
	}
	return string(data)
}

func compactFindings(in []pipeline.Finding) []pipeline.Finding {
	out := make([]pipeline.Finding, len(in))
	for i, f := range in {
		f.Evidence = nil
		f.PositiveChecks = nil
		f.NegativeChecks = nil
		out[i] = f
	}
	return out
}

func compactRecipes(in []pipeline.Recipe) []pipeline.Recipe {
	out := make([]pipeline.Recipe, len(in))
	for i, r := range in {
		r.Candidate = nil
		out[i] = r
	}
	return out
}

type mcpReplayArgs struct {
	mcpRunArgs
	Recipes string `json:"recipes"`
	Target  string `json:"target"`
}

func toolReplay(ctx context.Context, raw json.RawMessage) (any, error) {
	var args mcpReplayArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("parse arguments: %w", err)
	}
	recipesPath := args.Recipes
	if recipesPath == "" && args.Env != "" {
		recipesPath = filepath.Join(args.Env, "recipes.json")
	}
	if recipesPath == "" {
		return nil, fmt.Errorf("recipes path or env is required")
	}
	recipes, err := pipeline.LoadRecipes(recipesPath)
	if err != nil {
		return nil, err
	}
	cfg, cleanup, err := mcpPipelineConfig(ctx, args.mcpRunArgs)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	target := args.Target
	if target == "" && args.Env != "" {
		target = cfg.BaseURL
	}
	if target != "" {
		target = pipeline.MapSandboxHostURL(target)
		if err := pipeline.RewriteRecipesTarget(recipes, target); err != nil {
			return nil, err
		}
	}
	report, err := pipeline.New(cfg).Replay(ctx, recipes)
	if err != nil {
		return nil, err
	}
	type result struct {
		*pipeline.ReplayReport
		AllFixed bool `json:"all_fixed"`
	}
	return result{ReplayReport: report, AllFixed: report.Unfixed() == 0}, nil
}

type mcpStrixArgs struct {
	Run        string `json:"run"`
	BaseURL    string `json:"base_url"`
	Class      string `json:"class"`
	Point      string `json:"point"`
	Payload    string `json:"payload"`
	Marker     string `json:"marker"`
	OtherID    string `json:"other_id"`
	Negative   string `json:"negative"`
	Technique  string `json:"technique"`
	Dialect    string `json:"dialect"`
	DelayMS    string `json:"delay_ms"`
	Stack      string `json:"stack"`
	Severity   string `json:"severity"`
	URLSubstr  string `json:"url_substr"`
	HAR        string `json:"har"`
	CaidoURL   string `json:"caido_url"`
	CaidoToken string `json:"caido_token"`
}

func toolImportStrix(raw json.RawMessage) (any, error) {
	var args mcpStrixArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("parse arguments: %w", err)
	}
	if strings.TrimSpace(args.Run) == "" {
		return nil, fmt.Errorf("run is required")
	}
	res, err := pipeline.ImportStrixRun(args.Run, pipeline.ImportOptions{
		Class:      args.Class,
		Point:      args.Point,
		BaseURL:    args.BaseURL,
		Payload:    args.Payload,
		Marker:     args.Marker,
		OtherID:    args.OtherID,
		Negative:   args.Negative,
		Technique:  args.Technique,
		Dialect:    args.Dialect,
		DelayMS:    args.DelayMS,
		Stack:      args.Stack,
		Severity:   args.Severity,
		URLSubstr:  args.URLSubstr,
		HARPath:    args.HAR,
		CaidoURL:   defaultStr(args.CaidoURL, defaultCaido()),
		CaidoToken: defaultStr(args.CaidoToken, defaultCaidoToken()),
	})
	if err != nil {
		return nil, err
	}
	if res.Candidates == nil {
		res.Candidates = []pipeline.Candidate{}
	}
	return res, nil
}

func toolListContracts() (any, error) {
	type contractInfo struct {
		Class         string   `json:"class"`
		Summary       string   `json:"summary"`
		RequiredHints []string `json:"required_hints,omitempty"`
		UsefulHints   []string `json:"useful_hints,omitempty"`
	}
	classes := []contractInfo{
		{Class: "sqli", Summary: "SQL injection: error-based (default), boolean, or time-based via hint.technique", UsefulHints: []string{"technique", "payload", "dialect", "delay_ms", "true_payload", "false_payload", "quote", "comment"}},
		{Class: "xss", Summary: "Reflected XSS: payload reflected raw in a 200 response", UsefulHints: []string{"payload"}},
		{Class: "stored_xss", Summary: "Stored XSS: payload rendered on view step and present in server state", RequiredHints: []string{"state_command"}, UsefulHints: []string{"payload", "marker", "state_marker"}},
		{Class: "ssrf", Summary: "SSRF: target fetches a local callback URL during replay", UsefulHints: []string{"payload"}},
		{Class: "idor", Summary: "IDOR: cross-object read using hint.other_id and hint.marker", RequiredHints: []string{"other_id", "marker"}},
		{Class: "auth_bypass", Summary: "Auth bypass via header/payload (default X-Forwarded-For: 127.0.0.1) reaching hint.marker", RequiredHints: []string{"marker"}, UsefulHints: []string{"payload"}},
		{Class: "rce", Summary: "Command injection: default payload 127.0.0.1;id expecting uid= in body", UsefulHints: []string{"payload", "marker"}},
		{Class: "ssti", Summary: "Server-side template injection: default {{7*7}} expecting 49 or hint.marker", UsefulHints: []string{"payload", "marker", "engine"}},
		{Class: "xxe", Summary: "XXE external parameter entity on point=body XML via callback", UsefulHints: []string{"payload"}},
		{Class: "nosqli", Summary: "NoSQL operator injection (default {\"$ne\":null}) via json:<path> or hint.payload", UsefulHints: []string{"payload", "marker"}},
		{Class: "authz", Summary: "Cross-session authorization differential using a two-step chain with session profiles", RequiredHints: []string{}, UsefulHints: []string{"marker", "ignore", "baseline_step", "target_step", "marker_step"}},
	}
	return map[string]any{
		"classes": classes,
		"points":  []string{"query:<name>", "header:<name>", "cookie:<name>", "body", "body:<field>", "json:<path>", "path"},
		"check_kinds": []string{
			"status_eq", "status_in", "status_differs_from", "status_equals_from",
			"body_contains", "body_not_contains", "body_regex", "body_not_regex",
			"body_differs_from", "body_equals_from",
			"header_contains", "header_equals", "header_differs_from", "header_equals_from",
			"json_path_contains", "json_path_equals",
			"response_differs_from", "response_equals_from",
			"callback_hit", "callback_not_hit", "state_contains", "state_not_contains",
			"duration_delta_gte", "duration_delta_lt",
		},
		"tiers": map[string]string{
			"verified":   "positive proven 2/2 and negative control clean",
			"flaky":      "positive proven 1/2",
			"reproduced": "positive proven 2/2 but negative control also shows the effect",
			"candidate":  "positive not proven",
		},
	}, nil
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
