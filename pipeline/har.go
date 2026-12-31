package pipeline

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// ImportOptions selects captured traffic and annotates imported candidates.
type ImportOptions struct {
	Class        string
	Point        string
	BaseURL      string // resolves relative endpoints (Strix import)
	HARPath      string // captured traffic HAR joined to Strix findings
	CaidoURL     string // Caido instance URL for fetching Strix http_exchange_ids
	CaidoToken   string // optional Caido bearer token (guest login when empty)
	Severity     string
	Stack        string
	ID           string
	Title        string
	URLSubstr    string
	Payload      string
	Marker       string
	OtherID      string
	Negative     string
	Technique    string   // sqli: error (default), boolean, or time
	Dialect      string   // sqli time: sqlite, mysql, postgres, mssql, oracle
	DelayMS      string   // sqli time: sleep milliseconds (default 1000)
	TruePayload  string   // sqli boolean: hint.true_payload
	FalsePayload string   // sqli boolean: hint.false_payload
	Chain        bool     // combine matched HAR entries (or raw blocks) into one chain
	TargetStep   string   // step name, "#N", or last
	Extracts     []string // STEP:NAME=REGEX specs, e.g. "#1:token=name=\"csrf\" value=\"([^\"]+)\""
}

type harDoc struct {
	Log struct {
		Entries []harEntry `json:"entries"`
	} `json:"log"`
}

type harEntry struct {
	Request harRequest `json:"request"`
}

type harRequest struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	Headers []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"headers"`
	PostData *struct {
		Text     string `json:"text"`
		MimeType string `json:"mimeType"`
	} `json:"postData"`
}

type harMatch struct {
	entryIndex int
	req        Request
}

// CandidatesFromHAR converts matching HAR entries into candidates. Browser
// devtools "Save all as HAR" or proxy HAR exports both work. With Chain=true
// all matching entries become one multi-request candidate.
func CandidatesFromHAR(data []byte, opts ImportOptions) ([]Candidate, error) {
	if opts.Class == "" || opts.Point == "" {
		return nil, fmt.Errorf("import requires class and point")
	}
	var doc harDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse HAR: %w", err)
	}
	hints := importHints(opts)
	class := strings.ToLower(opts.Class)
	var matches []harMatch
	for i, e := range doc.Log.Entries {
		if strings.TrimSpace(e.Request.URL) == "" {
			continue
		}
		if opts.URLSubstr != "" && !strings.Contains(e.Request.URL, opts.URLSubstr) {
			continue
		}
		req := Request{
			Method: strings.ToUpper(defaultStr(e.Request.Method, "GET")),
			URL:    e.Request.URL,
		}
		for _, h := range e.Request.Headers {
			name := strings.TrimSpace(h.Name)
			if name == "" || strings.HasPrefix(name, ":") {
				continue
			}
			switch strings.ToLower(name) {
			case "content-length", "host", "connection":
				continue
			}
			req.Headers = addRequestHeader(req.Headers, name, h.Value)
		}
		if e.Request.PostData != nil && e.Request.PostData.Text != "" {
			req.Body = e.Request.PostData.Text
		}
		matches = append(matches, harMatch{entryIndex: i, req: req})
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no HAR entries matched")
	}

	if opts.Chain {
		steps := make([]Step, len(matches))
		for i, m := range matches {
			steps[i] = Step{Name: fmt.Sprintf("step-%d", i+1), Request: m.req}
		}
		if err := applyExtractSpecs(steps, opts.Extracts); err != nil {
			return nil, err
		}
		c := Candidate{
			Class:      class,
			Severity:   opts.Severity,
			Stack:      opts.Stack,
			Point:      opts.Point,
			Hint:       cloneHints(hints),
			Chain:      steps,
			TargetStep: opts.TargetStep,
			ID:         opts.ID,
			Title:      opts.Title,
		}
		if c.ID == "" {
			c.ID = fmt.Sprintf("har-chain-%s-%d", class, len(steps))
		}
		if c.Title == "" {
			c.Title = fmt.Sprintf("%s chain (%d steps) on %s", class, len(steps), requestTarget(matches[0].req))
		}
		return []Candidate{c}, nil
	}
	if len(opts.Extracts) > 0 {
		return nil, fmt.Errorf("--extract requires --chain for HAR import")
	}

	out := make([]Candidate, 0, len(matches))
	for matchIdx, m := range matches {
		c := Candidate{
			Class:    class,
			Severity: opts.Severity,
			Stack:    opts.Stack,
			Point:    opts.Point,
			Request:  m.req,
			Hint:     cloneHints(hints),
		}
		c.ID = harCandidateID(opts, m.entryIndex, matchIdx, m.req.URL, class)
		c.Title = opts.Title
		if c.Title == "" {
			c.Title = defaultTitle(class, m.req)
		}
		out = append(out, c)
	}
	return out, nil
}

func harCandidateID(opts ImportOptions, entryIndex, matchIndex int, rawURL, class string) string {
	if opts.ID != "" {
		if matchIndex == 0 {
			return opts.ID
		}
		return fmt.Sprintf("%s-%d", opts.ID, matchIndex+1)
	}
	u, err := url.Parse(rawURL)
	path := rawURL
	if err == nil {
		path = u.Path
	}
	slug := sanitizeID(strings.Trim(path, "/"))
	if slug == "" {
		slug = "root"
	}
	return fmt.Sprintf("har-%03d-%s-%s", entryIndex+1, class, slug)
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func requestTarget(req Request) string {
	u, err := url.Parse(req.URL)
	if err == nil {
		return req.Method + " " + u.Host + u.Path
	}
	return req.Method + " " + req.URL
}

func defaultTitle(class string, req Request) string {
	return fmt.Sprintf("%s on %s", class, requestTarget(req))
}

func importHints(opts ImportOptions) map[string]string {
	h := map[string]string{}
	if opts.Payload != "" {
		h["payload"] = opts.Payload
	}
	if opts.Marker != "" {
		h["marker"] = opts.Marker
	}
	if opts.OtherID != "" {
		h["other_id"] = opts.OtherID
	}
	if opts.Negative != "" {
		h["negative"] = opts.Negative
	}
	if opts.Technique != "" {
		h["technique"] = opts.Technique
	}
	if opts.Dialect != "" {
		h["dialect"] = opts.Dialect
	}
	if opts.DelayMS != "" {
		h["delay_ms"] = opts.DelayMS
	}
	if opts.TruePayload != "" {
		h["true_payload"] = opts.TruePayload
	}
	if opts.FalsePayload != "" {
		h["false_payload"] = opts.FalsePayload
	}
	if len(h) == 0 {
		return nil
	}
	return h
}

func cloneHints(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// applyExtractSpecs applies CLI-style specs such as
// "#1:token=name=\"csrf\" value=\"([^\"]+)\"" to chain steps.
func applyExtractSpecs(steps []Step, specs []string) error {
	for _, spec := range specs {
		lhs, pattern, ok := strings.Cut(spec, "=")
		if !ok || strings.TrimSpace(pattern) == "" {
			return fmt.Errorf("bad extract %q, want STEP:NAME=REGEX", spec)
		}
		stepSel, name, ok := strings.Cut(lhs, ":")
		if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(stepSel) == "" {
			return fmt.Errorf("bad extract %q, want STEP:NAME=REGEX", spec)
		}
		idx, err := resolveStepSelector(stepSel, steps)
		if err != nil {
			return fmt.Errorf("extract %q: %w", spec, err)
		}
		steps[idx].Extract = append(steps[idx].Extract, Extract{
			Name:    strings.TrimSpace(name),
			Kind:    "regex",
			Pattern: pattern,
		})
	}
	return nil
}

// CandidateFromRaw converts a raw HTTP request file (Burp "Copy request",
// netcat capture, or multiple requests separated by "###" lines) into a
// candidate. Relative targets need baseURL.
func CandidateFromRaw(raw []byte, baseURL string, opts ImportOptions) (Candidate, error) {
	if opts.Class == "" || opts.Point == "" {
		return Candidate{}, fmt.Errorf("import requires class and point")
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	blocks := splitRawBlocks(text)
	if len(blocks) == 0 {
		return Candidate{}, fmt.Errorf("empty raw request")
	}
	steps := make([]Step, 0, len(blocks))
	for i, block := range blocks {
		req, err := parseRawRequest(block, baseURL)
		if err != nil {
			return Candidate{}, fmt.Errorf("request %d: %w", i+1, err)
		}
		steps = append(steps, Step{Name: fmt.Sprintf("step-%d", i+1), Request: req})
	}
	if err := applyExtractSpecs(steps, opts.Extracts); err != nil {
		return Candidate{}, err
	}
	class := strings.ToLower(opts.Class)
	c := Candidate{
		Class:      class,
		Severity:   opts.Severity,
		Stack:      opts.Stack,
		Point:      opts.Point,
		Hint:       importHints(opts),
		ID:         opts.ID,
		Title:      opts.Title,
		TargetStep: opts.TargetStep,
	}
	if len(steps) == 1 && len(opts.Extracts) == 0 && !opts.Chain {
		c.Request = steps[0].Request
	} else {
		c.Chain = steps
	}
	if c.ID == "" {
		if len(steps) > 1 {
			c.ID = fmt.Sprintf("raw-chain-%s-%d", class, len(steps))
		} else {
			c.ID = "raw-" + class
		}
	}
	if c.Title == "" {
		if len(steps) > 1 {
			c.Title = fmt.Sprintf("%s chain (%d steps) on %s", class, len(steps), requestTarget(steps[0].Request))
		} else {
			c.Title = defaultTitle(class, steps[0].Request)
		}
	}
	return c, nil
}

func splitRawBlocks(text string) []string {
	var blocks []string
	var cur []string
	flush := func() {
		block := strings.Trim(strings.Join(cur, "\n"), "\n")
		if strings.TrimSpace(block) != "" {
			blocks = append(blocks, block)
		}
		cur = nil
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "###" {
			flush()
			continue
		}
		cur = append(cur, line)
	}
	flush()
	return blocks
}

func parseRawRequest(block, baseURL string) (Request, error) {
	head, body, _ := strings.Cut(block, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return Request{}, fmt.Errorf("empty raw request")
	}
	reqLine := strings.Fields(lines[0])
	if len(reqLine) < 2 {
		return Request{}, fmt.Errorf("bad request line %q", lines[0])
	}
	method := strings.ToUpper(reqLine[0])
	target := reqLine[1]

	reqURL := target
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		if baseURL == "" {
			return Request{}, fmt.Errorf("relative target %q needs a base URL", target)
		}
		base, err := url.Parse(strings.TrimRight(baseURL, "/"))
		if err != nil || base.Scheme == "" || base.Host == "" {
			return Request{}, fmt.Errorf("invalid base URL %q", baseURL)
		}
		rel, err := url.Parse(target)
		if err != nil {
			return Request{}, fmt.Errorf("invalid request target %q", target)
		}
		base.Path = strings.TrimRight(base.Path, "/") + rel.Path
		base.RawQuery = rel.RawQuery
		reqURL = base.String()
	}

	req := Request{Method: method, URL: reqURL, Body: strings.TrimRight(body, "\n")}
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		switch strings.ToLower(name) {
		case "content-length", "host", "connection":
			continue
		}
		req.Headers = addRequestHeader(req.Headers, name, value)
	}
	return req, nil
}

// addRequestHeader appends repeated header fields instead of overwriting them.
// HTTP/2 clients often emit several cookie header entries.
func addRequestHeader(headers map[string]string, name, value string) map[string]string {
	if headers == nil {
		headers = map[string]string{}
	}
	if k := headerKey(headers, name); k != "" {
		sep := ", "
		if strings.EqualFold(name, "Cookie") {
			sep = "; "
		}
		headers[k] = headers[k] + sep + value
		return headers
	}
	headers[name] = value
	return headers
}
