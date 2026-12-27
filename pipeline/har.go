package pipeline

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// ImportOptions selects captured traffic and annotates imported candidates.
type ImportOptions struct {
	Class     string
	Point     string
	Severity  string
	Stack     string
	ID        string
	Title     string
	URLSubstr string
	Payload   string
	Marker    string
	OtherID   string
	Negative  string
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

// CandidatesFromHAR converts matching HAR entries into candidates. Browser
// devtools "Save all as HAR" or proxy HAR exports both work.
func CandidatesFromHAR(data []byte, opts ImportOptions) ([]Candidate, error) {
	if opts.Class == "" || opts.Point == "" {
		return nil, fmt.Errorf("import requires class and point")
	}
	var doc harDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse HAR: %w", err)
	}
	hints := importHints(opts)
	var out []Candidate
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
			if req.Headers == nil {
				req.Headers = map[string]string{}
			}
			req.Headers[name] = h.Value
		}
		if e.Request.PostData != nil && e.Request.PostData.Text != "" {
			req.Body = e.Request.PostData.Text
		}
		c := Candidate{
			Class:    strings.ToLower(opts.Class),
			Severity: opts.Severity,
			Stack:    opts.Stack,
			Point:    opts.Point,
			Request:  req,
			Hint:     cloneHints(hints),
		}
		c.ID = harCandidateID(opts, i, len(out), e.Request.URL, c.Class)
		c.Title = opts.Title
		if c.Title == "" {
			c.Title = defaultTitle(c.Class, req)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no HAR entries matched")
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

func defaultTitle(class string, req Request) string {
	u, err := url.Parse(req.URL)
	target := req.URL
	if err == nil {
		target = u.Host + u.Path
	}
	return fmt.Sprintf("%s on %s %s", class, req.Method, target)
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

// CandidateFromRaw converts a raw HTTP request file (Burp "Copy request",
// netcat capture, or devtools "Copy as cURL" body-less equivalent) into a
// candidate. Relative targets need baseURL.
func CandidateFromRaw(raw []byte, baseURL string, opts ImportOptions) (Candidate, error) {
	if opts.Class == "" || opts.Point == "" {
		return Candidate{}, fmt.Errorf("import requires class and point")
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	head, body, _ := strings.Cut(text, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return Candidate{}, fmt.Errorf("empty raw request")
	}
	reqLine := strings.Fields(lines[0])
	if len(reqLine) < 2 {
		return Candidate{}, fmt.Errorf("bad request line %q", lines[0])
	}
	method := strings.ToUpper(reqLine[0])
	target := reqLine[1]

	reqURL := target
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		if baseURL == "" {
			return Candidate{}, fmt.Errorf("relative target %q needs a base URL", target)
		}
		base, err := url.Parse(strings.TrimRight(baseURL, "/"))
		if err != nil || base.Scheme == "" || base.Host == "" {
			return Candidate{}, fmt.Errorf("invalid base URL %q", baseURL)
		}
		rel, err := url.Parse(target)
		if err != nil {
			return Candidate{}, fmt.Errorf("invalid request target %q", target)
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
		if req.Headers == nil {
			req.Headers = map[string]string{}
		}
		req.Headers[name] = value
	}

	c := Candidate{
		Class:    strings.ToLower(opts.Class),
		Severity: opts.Severity,
		Stack:    opts.Stack,
		Point:    opts.Point,
		Request:  req,
		Hint:     importHints(opts),
		ID:       opts.ID,
		Title:    opts.Title,
	}
	if c.ID == "" {
		c.ID = "raw-" + c.Class
	}
	if c.Title == "" {
		c.Title = defaultTitle(c.Class, req)
	}
	return c, nil
}
