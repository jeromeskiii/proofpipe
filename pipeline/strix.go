package pipeline

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// StrixFinding is one record from a Strix run's vulnerabilities.json. Only the
// fields needed to build a proof candidate are decoded.
type StrixFinding struct {
	ID                string   `json:"id"`
	Title             string   `json:"title"`
	Severity          string   `json:"severity"`
	Description       string   `json:"description"`
	Impact            string   `json:"impact"`
	Target            string   `json:"target"`
	TechnicalAnalysis string   `json:"technical_analysis"`
	PoCDescription    string   `json:"poc_description"`
	PoCScriptCode     string   `json:"poc_script_code"`
	Evidence          string   `json:"evidence"`
	Endpoint          string   `json:"endpoint"`
	Method            string   `json:"method"`
	CWE               string   `json:"cwe"`
	CVSS              float64  `json:"cvss"`
	FindingClass      string   `json:"finding_class"`
	Confidence        string   `json:"confidence"`
	HTTPExchangeIDs   []string `json:"http_exchange_ids"`
	Timestamp         string   `json:"timestamp"`
}

// StrixSkipped records a Strix finding that could not become a proof candidate.
type StrixSkipped struct {
	FindingID string `json:"finding_id"`
	Title     string `json:"title"`
	Reason    string `json:"reason"`
}

// StrixImport is the result of converting a Strix run into candidates.
type StrixImport struct {
	RunPath    string         `json:"run_path"`
	Findings   int            `json:"findings"`
	Candidates []Candidate    `json:"candidates"`
	Captured   int            `json:"captured"` // candidates whose request came from captured traffic or a PoC script
	Skipped    []StrixSkipped `json:"skipped,omitempty"`
	Warnings   []string       `json:"warnings,omitempty"`
}

// LoadStrixFindings reads vulnerabilities.json from a Strix run directory or
// directly from a vulnerabilities.json file.
func LoadStrixFindings(runPath string) ([]StrixFinding, string, error) {
	if strings.TrimSpace(runPath) == "" {
		return nil, "", fmt.Errorf("strix run path is required")
	}
	path := runPath
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		path = filepath.Join(path, "vulnerabilities.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, path, err
	}
	var findings []StrixFinding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil, path, fmt.Errorf("parse strix vulnerabilities.json: %w", err)
	}
	return findings, path, nil
}

// ImportStrixRun converts a Strix run's findings into proofpipe candidates.
// Request fidelity, best first:
//  1. a matching captured request from ImportOptions.HARPath (method, URL,
//     headers, body preserved),
//  2. request details parsed from the finding's PoC script/evidence (curl,
//     fetch, python requests),
//  3. endpoint + method from the finding itself.
//
// Only findings that map to a supported HTTP proof contract and an injectable
// point are emitted; everything else is reported in Skipped with a reason.
// ImportOptions.Class and Point override inference for every finding.
func ImportStrixRun(runPath string, opts ImportOptions) (*StrixImport, error) {
	findings, path, err := LoadStrixFindings(runPath)
	if err != nil {
		return nil, err
	}
	var captured []Request
	if strings.TrimSpace(opts.HARPath) != "" {
		captured, err = loadHARRequests(opts.HARPath)
		if err != nil {
			return nil, fmt.Errorf("load traffic HAR: %w", err)
		}
	}
	out := &StrixImport{RunPath: path, Findings: len(findings)}
	var caido map[string]Request
	if strings.TrimSpace(opts.CaidoURL) != "" {
		var ids []string
		for _, f := range findings {
			ids = append(ids, f.HTTPExchangeIDs...)
		}
		if len(ids) > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			fetched, warnings, cerr := FetchCaidoExchanges(ctx, opts.CaidoURL, opts.CaidoToken, ids)
			cancel()
			if cerr != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("caido exchange fetch failed: %v", cerr))
			} else {
				caido = fetched
				out.Warnings = append(out.Warnings, warnings...)
			}
		}
	}
	hints := importHints(opts)
	for i, f := range findings {
		c, fromCapture, reason := strixCandidate(f, i, opts, hints, captured, caido)
		if reason != "" {
			id := strings.TrimSpace(f.ID)
			if id == "" {
				id = fmt.Sprintf("finding-%03d", i+1)
			}
			out.Skipped = append(out.Skipped, StrixSkipped{FindingID: id, Title: f.Title, Reason: reason})
			continue
		}
		if fromCapture {
			out.Captured++
		}
		out.Candidates = append(out.Candidates, c)
	}
	return out, nil
}

var (
	strixURLRe    = regexp.MustCompile(`https?://[^\s'"<>()]+`)
	strixCurlMeth = regexp.MustCompile(`(?:-X|--request)\s+([A-Za-z]+)`)
	strixCurlPos  = regexp.MustCompile(`(?m)\bcurl\s+`)
	strixFetchRe  = regexp.MustCompile("fetch\\(\\s*[\"'`]([^\"'`]+)[\"'`]")
	strixFetchM   = regexp.MustCompile(`method\s*:\s*["']([A-Za-z]+)["']`)
	strixHeaderRe = regexp.MustCompile(`["']([^"']+)["']\s*:\s*["']([^"']*)["']`)
	strixReqRe    = regexp.MustCompile(`requests\.(get|post|put|patch|delete|head|options)\(\s*(?:f|r)?["']([^"']+)["']`)
	strixReqCall  = regexp.MustCompile(`requests\.request\(\s*["']([A-Za-z]+)["']\s*,\s*(?:f|r)?["']([^"']+)["']`)
)

type pocRequest struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
}

func strixCandidate(f StrixFinding, index int, opts ImportOptions, hints map[string]string, captured []Request, caido map[string]Request) (Candidate, bool, string) {
	class := strings.ToLower(strings.TrimSpace(opts.Class))
	if class == "" {
		class = inferStrixClass(f)
		if class == "" {
			return Candidate{}, false, "no supported class inferred from CWE/title (override with --class)"
		}
	}
	endpointURL, endpointMethod := parseStrixEndpoint(f.Endpoint, strixMethod(f.Method))
	poc := extractStrixRequest(f)

	req := Request{}
	fromCapture := false
	usedCaido := false
	if len(caido) > 0 && len(f.HTTPExchangeIDs) > 0 {
		matchURL := endpointURL
		if matchURL == "" {
			matchURL = poc.URL
		}
		var fallback *Request
		for _, rawID := range f.HTTPExchangeIDs {
			id := strings.TrimSpace(rawID)
			r, ok := caido[id]
			if !ok {
				continue
			}
			if fallback == nil {
				copyReq := r
				fallback = &copyReq
			}
			if matchURL != "" && sameStrixPath(r.URL, matchURL) &&
				(endpointMethod == "" || strings.EqualFold(r.Method, endpointMethod)) {
				req = r
				usedCaido = true
				break
			}
		}
		if !usedCaido && fallback != nil {
			req = *fallback
			usedCaido = true
		}
		if usedCaido {
			fromCapture = true
		}
	}
	usedHAR := false
	if !usedCaido && len(captured) > 0 {
		matchURL := endpointURL
		if matchURL == "" {
			matchURL = poc.URL
		}
		if m, ok := matchHARRequest(captured, matchURL, endpointMethod); ok {
			req = m
			usedHAR = true
			fromCapture = true
		}
	}
	if !usedCaido && !usedHAR {
		rawURL := endpointURL
		method := endpointMethod
		if rawURL != "" {
			if poc.URL != "" && sameStrixPath(poc.URL, rawURL) {
				req.Headers = poc.Headers
				req.Body = poc.Body
				if method == "" {
					method = poc.Method
				}
				fromCapture = true
				if !isAbsHTTP(rawURL) && isAbsHTTP(poc.URL) {
					rawURL = poc.URL
				}
			}
		} else if isAbsHTTP(poc.URL) {
			rawURL = poc.URL
			method = poc.Method
			req.Headers = poc.Headers
			req.Body = poc.Body
			fromCapture = true
		}
		if rawURL == "" {
			return Candidate{}, false, "no HTTP endpoint/URL on finding (code/dependency finding)"
		}
		if method == "" {
			if req.Body != "" {
				method = "POST"
			} else {
				method = "GET"
			}
		}
		rawURL = applyStrixBaseURL(rawURL, opts.BaseURL)
		req.Method = method
		req.URL = rawURL
		if req.Headers == nil && len(poc.Headers) > 0 && fromCapture {
			req.Headers = poc.Headers
		}
		if req.Body == "" && fromCapture {
			req.Body = poc.Body
		}
	} else {
		if req.Method == "" {
			req.Method = endpointMethod
		}
		if req.Method == "" {
			req.Method = "GET"
		}
		req.URL = applyStrixBaseURL(req.URL, opts.BaseURL)
	}
	if strings.TrimSpace(req.URL) == "" {
		return Candidate{}, false, "no HTTP endpoint/URL on finding (code/dependency finding)"
	}
	if opts.URLSubstr != "" && !strings.Contains(req.URL, opts.URLSubstr) {
		return Candidate{}, false, fmt.Sprintf("endpoint %q does not match url-substr %q", req.URL, opts.URLSubstr)
	}
	point := strings.TrimSpace(opts.Point)
	if point == "" {
		point = inferStrixPoint(req.URL)
		if point == "" {
			point = inferStrixPointFromText(f, class)
		}
		if point == "" {
			switch strings.ToUpper(req.Method) {
			case "POST", "PUT", "PATCH":
				point = "body"
			default:
				return Candidate{}, false, "no query parameter on endpoint; pass --point"
			}
		}
	}
	id := strings.TrimSpace(f.ID)
	if id == "" {
		id = fmt.Sprintf("finding-%03d", index+1)
	}
	c := Candidate{
		ID:       "strix-" + id,
		Class:    class,
		Title:    defaultStrix(opts.Title, f.Title, "Strix finding "+id),
		Severity: defaultStrix(opts.Severity, strings.ToLower(strings.TrimSpace(f.Severity))),
		Stack:    opts.Stack,
		Point:    point,
		Request:  req,
	}
	if len(hints) > 0 {
		c.Hint = make(map[string]string, len(hints))
		for k, v := range hints {
			c.Hint[k] = v
		}
	}
	return c, fromCapture, ""
}

func defaultStrix(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

var strixHTTPMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true,
}

// strixMethod normalizes an HTTP method and rejects placeholders like "N/A".
func strixMethod(m string) string {
	u := strings.ToUpper(strings.TrimSpace(m))
	if strixHTTPMethods[u] {
		return u
	}
	return ""
}

// parseStrixEndpoint pulls a URL or path and method out of Strix's free-form
// endpoint field, e.g. "GET /api/agents/steer", "/api/v1/session", or a full
// URL.
func parseStrixEndpoint(endpoint, method string) (string, string) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return "", method
	}
	fields := strings.Fields(endpoint)
	if len(fields) >= 2 && strixHTTPMethods[strings.ToUpper(fields[0])] && (strings.HasPrefix(fields[1], "/") || strings.HasPrefix(fields[1], "http")) {
		return strings.Trim(fields[1], `"'()`), strings.ToUpper(fields[0])
	}
	for _, f := range fields {
		f = strings.Trim(f, `"'(),`)
		if strings.HasPrefix(f, "http://") || strings.HasPrefix(f, "https://") {
			return f, method
		}
	}
	for _, f := range fields {
		f = strings.Trim(f, `"'(),`)
		if f == "/" || !strings.HasPrefix(f, "/") {
			continue
		}
		if strings.HasSuffix(f, ".py") || strings.HasSuffix(f, ".md") || strings.Contains(f, ".py:") {
			continue
		}
		return f, method
	}
	return "", method
}

// inferStrixPoint picks the first query parameter of the endpoint as the
// injection point.
var (
	strixParamRe   = regexp.MustCompile("`?([A-Za-z_][A-Za-z0-9_]*)`?\\s+(?:(?i:query|form)\\s+)?parameter")
	strixHeaderRe2 = regexp.MustCompile(`\b(X-[A-Za-z0-9-]+|Forwarded)\b`)
)

var strixParamStopwords = map[string]bool{
	"a": true, "an": true, "the": true, "this": true, "that": true, "one": true, "same": true,
	"single": true, "query": true, "get": true, "post": true, "put": true, "method": true,
	"http": true, "endpoint": true, "path": true, "request": true,
	"response": true, "input": true, "vulnerable": true, "affected": true, "header": true,
	"headers": true, "body": true, "cookie": true, "parameter": true, "parameters": true,
	"user": true, "arbitrary": true, "raw": true, "hidden": true, "without": true,
}

// inferStrixPointFromText recovers an injection point from the finding's prose
// when the endpoint carries no query string: header spoofing headers for
// auth_bypass, and named "<name> parameter" hints for query-driven classes.
func inferStrixPointFromText(f StrixFinding, class string) string {
	text := strings.Join([]string{f.Title, f.Description, f.TechnicalAnalysis, f.PoCDescription}, " ")
	if class == "auth_bypass" {
		lower := strings.ToLower(text)
		if m := strixHeaderRe2.FindString(text); m != "" {
			return "header:" + m
		}
		if strings.Contains(lower, "forwarded") || strings.Contains(lower, "spoof") || strings.Contains(lower, "header") || strings.Contains(lower, "ip allowlist") || strings.Contains(lower, "ip-based") {
			return "header:X-Forwarded-For"
		}
		return ""
	}
	switch class {
	case "sqli", "xss", "stored_xss", "ssrf", "ssti", "nosqli", "idor", "rce":
		for _, m := range strixParamRe.FindAllStringSubmatch(text, -1) {
			if len(m) < 2 {
				continue
			}
			name := strings.TrimSpace(m[1])
			if name == "" || strixParamStopwords[strings.ToLower(name)] {
				continue
			}
			return "query:" + name
		}
	}
	return ""
}

func inferStrixPoint(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return ""
	}
	for _, pair := range strings.Split(u.RawQuery, "&") {
		if pair == "" {
			continue
		}
		key := pair
		if k, _, ok := strings.Cut(pair, "="); ok {
			key = k
		}
		if key != "" {
			return "query:" + key
		}
	}
	return ""
}

func inferStrixClass(f StrixFinding) string {
	if c := classFromCWE(f.CWE); c != "" {
		return c
	}
	head := strings.ToLower(f.Title + " " + f.Description)
	body := strings.ToLower(f.TechnicalAnalysis + " " + f.PoCDescription + " " + f.PoCScriptCode + " " + f.Evidence)
	for _, text := range []string{head, body} {
		if c := classFromText(text); c != "" {
			return c
		}
	}
	return ""
}

func classFromCWE(raw string) string {
	up := strings.ToUpper(strings.TrimSpace(raw))
	up = strings.TrimPrefix(up, "CWE-")
	up = strings.TrimPrefix(up, "CWE")
	up = strings.TrimLeft(up, "-: ")
	digits := ""
	for _, r := range up {
		if r >= '0' && r <= '9' {
			digits += string(r)
		} else {
			break
		}
	}
	switch digits {
	case "89", "564":
		return "sqli"
	case "79":
		return "xss"
	case "918":
		return "ssrf"
	case "78", "77", "74", "94", "502", "917":
		return "rce"
	case "1336":
		return "ssti"
	case "611", "827":
		return "xxe"
	case "943":
		return "nosqli"
	case "639":
		return "idor"
	case "284", "862", "863", "566":
		return "authz"
	case "288", "306", "287", "290", "1390", "345":
		return "auth_bypass"
	}
	return ""
}

func classFromText(text string) string {
	switch {
	case strings.Contains(text, "nosql"):
		return "nosqli"
	case strings.Contains(text, "sql injection") || strings.Contains(text, "sqli"):
		return "sqli"
	case strings.Contains(text, "cross-site scripting") || strings.Contains(text, "xss"):
		return "xss"
	case strings.Contains(text, "server-side request forgery") || strings.Contains(text, "ssrf"):
		return "ssrf"
	case strings.Contains(text, "server-side template") || strings.Contains(text, "template injection") || strings.Contains(text, "ssti"):
		return "ssti"
	case strings.Contains(text, "xml external entity") || strings.Contains(text, "xxe"):
		return "xxe"
	case strings.Contains(text, "insecure direct object") || strings.Contains(text, "idor"):
		return "idor"
	case strings.Contains(text, "authorization bypass") || strings.Contains(text, "broken access control") || strings.Contains(text, "privilege escalation"):
		return "authz"
	case strings.Contains(text, "authentication bypass") || strings.Contains(text, "auth bypass") || strings.Contains(text, "unauthenticated"):
		return "auth_bypass"
	case strings.Contains(text, "remote code execution") || strings.Contains(text, "command injection") || strings.Contains(text, "rce"):
		return "rce"
	}
	return ""
}

// ---- Request extraction from PoC scripts/evidence ----

func extractStrixRequest(f StrixFinding) pocRequest {
	text := strings.Join([]string{f.PoCScriptCode, f.PoCDescription, f.Evidence}, "\n")
	if req, ok := extractCurlRequest(text); ok {
		return req
	}
	if req, ok := extractFetchRequest(text); ok {
		return req
	}
	if req, ok := extractPythonRequest(text); ok {
		return req
	}
	if u := strixURLRe.FindString(text); u != "" {
		u = strings.TrimRight(u, ".,;:`")
		method := ""
		if mm := strixCurlMeth.FindStringSubmatch(text); len(mm) == 2 {
			method = strings.ToUpper(mm[1])
		}
		return pocRequest{URL: u, Method: method}
	}
	return pocRequest{}
}

func extractCurlRequest(text string) (pocRequest, bool) {
	loc := strixCurlPos.FindStringIndex(text)
	if loc == nil {
		return pocRequest{}, false
	}
	rest := text[loc[1]:]
	tokens := shellTokens(rest)
	req := pocRequest{Headers: map[string]string{}}
	method := ""
	hasData := false
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		next := func() string {
			if i+1 < len(tokens) {
				i++
				return tokens[i]
			}
			return ""
		}
		switch tok {
		case "-X", "--request":
			method = strings.ToUpper(next())
		case "-H", "--header":
			if k, v, ok := strings.Cut(next(), ":"); ok && strings.TrimSpace(k) != "" {
				req.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		case "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode":
			req.Body = next()
			hasData = true
		case "--json":
			req.Body = next()
			req.Headers["Content-Type"] = "application/json"
			hasData = true
		case "-b", "--cookie":
			ck := next()
			if prev := req.Headers["Cookie"]; prev != "" {
				req.Headers["Cookie"] = prev + "; " + ck
			} else {
				req.Headers["Cookie"] = ck
			}
		case "-A", "--user-agent":
			req.Headers["User-Agent"] = next()
		case "-u", "--user":
			cred := next()
			req.Headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(cred))
		case "--url":
			req.URL = next()
		default:
			if strings.HasPrefix(tok, "-") {
				continue
			}
			if req.URL == "" && (strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://")) {
				req.URL = tok
			}
		}
	}
	if req.URL == "" {
		return pocRequest{}, false
	}
	req.Method = method
	if req.Method == "" && hasData {
		req.Method = "POST"
	}
	if req.Method == "" {
		req.Method = "GET"
	}
	if len(req.Headers) == 0 {
		req.Headers = nil
	}
	return req, true
}

// shellTokens splits a shell command into words, honoring quotes and
// backslash line continuations. It stops at an unquoted command separator.
func shellTokens(s string) []string {
	var toks []string
	var cur strings.Builder
	inSingle, inDouble, esc := false, false, false
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			cur.WriteByte(c)
			esc = false
			continue
		}
		switch {
		case c == '\\' && !inSingle:
			if i+1 < len(s) && s[i+1] == '\n' {
				i++
				continue
			}
			esc = true
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case (c == ' ' || c == '\t' || c == '\r') && !inSingle && !inDouble:
			flush()
		case c == '\n' && !inSingle && !inDouble:
			flush()
			return toks
		case (c == ';' || c == '&' || c == '|') && !inSingle && !inDouble:
			flush()
			return toks
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return toks
}

func extractFetchRequest(text string) (pocRequest, bool) {
	m := strixFetchRe.FindStringSubmatch(text)
	if len(m) < 2 {
		return pocRequest{}, false
	}
	rawURL := strings.TrimSpace(m[1])
	if strings.Contains(rawURL, "${") || strings.Contains(rawURL, "<") {
		return pocRequest{}, false
	}
	req := pocRequest{URL: rawURL, Method: "GET"}
	if mm := strixFetchM.FindStringSubmatch(text); len(mm) == 2 {
		req.Method = strings.ToUpper(mm[1])
	}
	if idx := strings.Index(text, "headers"); idx >= 0 {
		if block := extractBalanced(text[idx:], '{', '}'); block != "" {
			req.Headers = parseJSHeaderBlock(block)
		}
	}
	if idx := strings.Index(text, "body:"); idx >= 0 {
		rest := text[idx+len("body:"):]
		if pos := strings.Index(rest, "JSON.stringify("); pos >= 0 && pos < 12 {
			rest = rest[pos+len("JSON.stringify("):]
			if block := extractBalanced(rest, '{', '}'); block != "" {
				req.Body = block
				if req.Headers == nil {
					req.Headers = map[string]string{}
				}
				req.Headers["Content-Type"] = "application/json"
			}
		} else {
			trimmed := strings.TrimSpace(rest)
			if strings.HasPrefix(trimmed, "'") || strings.HasPrefix(trimmed, `"`) || strings.HasPrefix(trimmed, "`") {
				q := trimmed[0]
				if end := strings.IndexByte(trimmed[1:], q); end >= 0 {
					req.Body = trimmed[1 : 1+end]
				}
			}
		}
	}
	if len(req.Headers) == 0 {
		req.Headers = nil
	}
	return req, true
}

func parseJSHeaderBlock(block string) map[string]string {
	out := map[string]string{}
	for _, m := range strixHeaderRe.FindAllStringSubmatch(block, -1) {
		if len(m) == 3 {
			out[strings.TrimSpace(m[1])] = strings.TrimSpace(m[2])
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractPythonRequest(text string) (pocRequest, bool) {
	method, rawURL := "", ""
	if m := strixReqRe.FindStringSubmatch(text); len(m) == 3 {
		method = strings.ToUpper(m[1])
		rawURL = m[2]
	} else if m := strixReqCall.FindStringSubmatch(text); len(m) == 3 {
		method = strings.ToUpper(m[1])
		rawURL = m[2]
	}
	if rawURL == "" || strings.Contains(rawURL, "{") || strings.Contains(rawURL, "<") {
		return pocRequest{}, false
	}
	req := pocRequest{URL: rawURL, Method: method}
	if idx := strings.Index(text, "headers"); idx >= 0 {
		if block := extractBalanced(text[idx:], '{', '}'); block != "" {
			req.Headers = parseJSHeaderBlock(block)
		}
	}
	if idx := strings.Index(text, "json="); idx >= 0 {
		rest := text[idx+len("json="):]
		rest = strings.TrimLeft(rest, " \t")
		if strings.HasPrefix(rest, "{") || strings.HasPrefix(rest, "[") {
			open := rest[0]
			close := byte('}')
			if open == '[' {
				close = ']'
			}
			if block := extractBalanced(rest, open, close); block != "" {
				req.Body = block
				if req.Headers == nil {
					req.Headers = map[string]string{}
				}
				req.Headers["Content-Type"] = "application/json"
			}
		}
	}
	if req.Body == "" {
		if idx := strings.Index(text, "data="); idx >= 0 {
			rest := strings.TrimLeft(text[idx+len("data="):], " \t")
			if strings.HasPrefix(rest, "'") || strings.HasPrefix(rest, `"`) {
				q := rest[0]
				if end := strings.IndexByte(rest[1:], q); end >= 0 {
					req.Body = rest[1 : 1+end]
				}
			}
		}
	}
	if len(req.Headers) == 0 {
		req.Headers = nil
	}
	if req.Body != "" && req.Method == "" {
		req.Method = "POST"
	}
	if req.Method == "" {
		req.Method = "GET"
	}
	return req, true
}

// extractBalanced returns the substring from the first open delimiter through
// its matching close delimiter, respecting single/double-quoted strings.
func extractBalanced(s string, open, close byte) string {
	start := strings.IndexByte(s, open)
	if start < 0 {
		return ""
	}
	depth := 0
	var quote byte
	esc := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if esc {
			esc = false
			continue
		}
		if quote != 0 {
			if c == '\\' && quote != '\'' {
				esc = true
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			if open == '{' {
				quote = c
			}
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}

// ---- Base URL rewriting and HAR join ----

func isAbsHTTP(raw string) bool {
	return strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://")
}

func applyStrixBaseURL(rawURL, baseURL string) string {
	baseURL = strings.TrimSpace(baseURL)
	if rawURL == "" {
		return rawURL
	}
	if baseURL == "" {
		return rawURL
	}
	base, err := url.Parse(baseURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return rawURL
	}
	if strings.HasPrefix(rawURL, "/") {
		return strings.TrimRight(base.String(), "/") + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || !u.IsAbs() {
		return rawURL
	}
	u.Scheme = base.Scheme
	u.Host = base.Host
	u.User = base.User
	return u.String()
}

func sameStrixPath(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	if err1 != nil || err2 != nil {
		return false
	}
	pa, pb := strings.TrimRight(ua.Path, "/"), strings.TrimRight(ub.Path, "/")
	if pa == "" {
		pa = "/"
	}
	if pb == "" {
		pb = "/"
	}
	return pa == pb
}

func loadHARRequests(path string) ([]Request, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc harDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse HAR: %w", err)
	}
	var reqs []Request
	for _, e := range doc.Log.Entries {
		if strings.TrimSpace(e.Request.URL) == "" {
			continue
		}
		req := Request{
			Method: strings.ToUpper(defaultStr(e.Request.Method, "GET")),
			URL:    e.Request.URL,
		}
		headers := map[string]string{}
		for _, h := range e.Request.Headers {
			name := strings.TrimSpace(h.Name)
			if name == "" || strings.HasPrefix(name, ":") {
				continue
			}
			switch strings.ToLower(name) {
			case "host", "content-length", "connection":
				continue
			}
			headers[name] = h.Value
		}
		if len(headers) > 0 {
			req.Headers = headers
		}
		if e.Request.PostData != nil && e.Request.PostData.Text != "" {
			req.Body = e.Request.PostData.Text
			if req.Headers == nil {
				req.Headers = map[string]string{}
			}
			if _, ok := headerLookup(req.Headers, "Content-Type"); !ok && e.Request.PostData.MimeType != "" {
				req.Headers["Content-Type"] = e.Request.PostData.MimeType
			}
		}
		reqs = append(reqs, req)
	}
	return reqs, nil
}

func headerLookup(h map[string]string, name string) (string, bool) {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

// matchHARRequest finds the captured HAR request best matching the finding's
// endpoint or PoC URL: same path required, then query match, then method match.
func matchHARRequest(reqs []Request, wantURL, wantMethod string) (Request, bool) {
	if wantURL == "" {
		return Request{}, false
	}
	want, err := url.Parse(wantURL)
	if err != nil {
		return Request{}, false
	}
	wantPath := strings.TrimRight(want.Path, "/")
	if wantPath == "" {
		wantPath = "/"
	}
	bestIdx, bestScore := -1, -1
	for i, r := range reqs {
		u, err := url.Parse(r.URL)
		if err != nil {
			continue
		}
		p := strings.TrimRight(u.Path, "/")
		if p == "" {
			p = "/"
		}
		if p != wantPath {
			continue
		}
		score := 1
		if u.RawQuery == want.RawQuery {
			score += 2
		}
		if wantMethod != "" && strings.EqualFold(r.Method, wantMethod) {
			score += 1
		}
		if wantMethod == "" && r.Method == "GET" {
			score += 1
		}
		if score > bestScore {
			bestIdx, bestScore = i, score
		}
	}
	if bestIdx < 0 {
		return Request{}, false
	}
	return cloneRequest(reqs[bestIdx]), true
}
