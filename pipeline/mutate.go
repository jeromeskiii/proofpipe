package pipeline

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

func cloneRequest(r Request) Request {
	out := r
	out.Headers = make(map[string]string, len(r.Headers))
	for k, v := range r.Headers {
		out.Headers[k] = v
	}
	return out
}

// splitRawQuery cuts rawURL around its query without letting net/url
// re-encode anything: head ends before the '?', query is the raw query text,
// and tail starts at the fragment '#'.
func splitRawQuery(rawURL string) (head, query, tail string) {
	head = rawURL
	hadQuery := false
	if i := strings.IndexByte(head, '?'); i >= 0 {
		head, query = rawURL[:i], rawURL[i+1:]
		hadQuery = true
	}
	if i := strings.IndexByte(query, '#'); i >= 0 {
		query, tail = query[:i], query[i:]
	} else if !hadQuery {
		if i := strings.IndexByte(head, '#'); i >= 0 {
			head, tail = head[:i], head[i:]
		}
	}
	return head, query, tail
}

// splicePath replaces the path of scheme://host/path... without letting
// net/url rewrite anything else: the value is percent-encoded as a path, and
// the authority bytes are kept as captured.
func splicePath(head, value string) string {
	base := head
	if i := strings.Index(base, "://"); i >= 0 {
		rest := base[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			base = base[:i+3+j]
		} else {
			base = head
		}
	}
	encoded := (&url.URL{Path: value}).EscapedPath()
	if encoded != "" && !strings.HasPrefix(encoded, "/") {
		encoded = "/" + encoded
	}
	return base + encoded
}

// queryEscapeForInsert escapes a decoded value for a raw query string. Spaces
// become %20 rather than '+', which is valid whether or not the target treats
// the query as form-encoded.
func queryEscapeForInsert(v string) string {
	return strings.ReplaceAll(url.QueryEscape(v), "+", "%20")
}

// splicePairs rewrites the value of the pair named name in a '&'-separated
// string, leaving every other byte — order, separators, encodings of the other
// pairs — untouched. The first match is replaced and later duplicates dropped,
// mirroring url.Values.Set. With remove, matching pairs and their '&' go away.
// value must already be escaped for its location.
func splicePairs(pairs, name, value string, remove bool) (string, bool) {
	if pairs == "" {
		if remove {
			return "", false
		}
		return name + "=" + value, true
	}
	segs := strings.Split(pairs, "&")
	out := make([]string, 0, len(segs)+1)
	replaced := false
	for _, seg := range segs {
		if seg != "" {
			rawName := seg
			if i := strings.IndexByte(seg, '='); i >= 0 {
				rawName = seg[:i]
			}
			if pairNameMatches(rawName, name) {
				if remove || replaced {
					continue
				}
				out = append(out, name+"="+value)
				replaced = true
				continue
			}
		}
		out = append(out, seg)
	}
	if !remove && !replaced {
		out = append(out, name+"="+value)
	}
	return strings.Join(out, "&"), replaced
}

// pairNameMatches compares a raw pair name with a decoded one, accepting a
// percent-encoded spelling of the same name.
func pairNameMatches(rawName, name string) bool {
	if rawName == name {
		return true
	}
	dec, err := url.QueryUnescape(rawName)
	return err == nil && dec == name
}

// rawPointValue returns the value of the point exactly as captured, so a
// negative control can put the original bytes back.
func rawPointValue(req Request, point string) (string, bool) {
	loc, name, err := splitPoint(point)
	if err != nil {
		return "", false
	}
	switch loc {
	case "query":
		_, query, _ := splitRawQuery(req.URL)
		return rawPairValue(query, name)
	case "body":
		if name == "" {
			return "", false
		}
		return rawPairValue(req.Body, name)
	}
	return "", false
}

func rawPairValue(pairs, name string) (string, bool) {
	for _, seg := range strings.Split(pairs, "&") {
		rawName, val, ok := strings.Cut(seg, "=")
		if ok && pairNameMatches(rawName, name) {
			return val, true
		}
	}
	return "", false
}

func splitPoint(point string) (loc, name string, err error) {
	idx := strings.Index(point, ":")
	if idx < 0 {
		if point == "path" || point == "body" {
			return point, "", nil
		}
		return "", "", fmt.Errorf("point %q must be <query|header|cookie|body|json|path>[:<name>]", point)
	}
	loc = strings.ToLower(strings.TrimSpace(point[:idx]))
	name = strings.TrimSpace(point[idx+1:])
	switch loc {
	case "query", "header", "cookie", "body", "json":
		if name == "" {
			return "", "", fmt.Errorf("point %q is missing a parameter name", point)
		}
		return loc, name, nil
	default:
		return "", "", fmt.Errorf("unsupported point location %q in %q", loc, point)
	}
}

// SetPoint returns a copy of req with the injection point set to value, or
// removed when remove is true. value is a decoded value: query and form-body
// bytes are escaped for their location, while every other byte of the request
// is preserved as captured.
func SetPoint(req Request, point, value string, remove bool) (Request, error) {
	return setPointEscape(req, point, value, remove, true)
}

// setPointEscape is SetPoint with control over value escaping. Callers that pass
// an already-captured raw value use escape=false so the bytes round-trip.
func setPointEscape(req Request, point, value string, remove, escape bool) (Request, error) {
	loc, name, err := splitPoint(point)
	if err != nil {
		return Request{}, err
	}
	out := cloneRequest(req)
	switch loc {
	case "query":
		u, err := url.Parse(req.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return Request{}, fmt.Errorf("invalid request URL %q", req.URL)
		}
		if escape {
			value = queryEscapeForInsert(value)
		}
		head, query, tail := splitRawQuery(req.URL)
		newQuery, _ := splicePairs(query, name, value, remove)
		if newQuery == "" {
			out.URL = head + tail
		} else {
			out.URL = head + "?" + newQuery + tail
		}
		return out, nil
	case "header":
		for k := range out.Headers {
			if strings.EqualFold(k, name) {
				delete(out.Headers, k)
			}
		}
		if !remove {
			out.Headers[name] = value
		}
		return out, nil
	case "cookie":
		if !validCookieName(name) {
			return Request{}, fmt.Errorf("invalid cookie name %q", name)
		}
		existing := headerValue(out.Headers, "Cookie")
		updated := setCookieHeaderValue(existing, name, value, remove)
		if updated == "" {
			if k := headerKey(out.Headers, "Cookie"); k != "" {
				delete(out.Headers, k)
			}
		} else {
			setHeader(out.Headers, "Cookie", updated)
		}
		return out, nil
	case "body":
		if name == "" {
			if remove {
				out.Body = ""
			} else {
				out.Body = value
			}
			return out, nil
		}
		ct := headerValue(out.Headers, "Content-Type")
		if ct != "" && !strings.Contains(strings.ToLower(ct), "application/x-www-form-urlencoded") {
			return Request{}, fmt.Errorf("body point requires application/x-www-form-urlencoded, got %q", ct)
		}
		bodyValue := value
		if escape {
			bodyValue = url.QueryEscape(value)
		}
		newBody, _ := splicePairs(req.Body, name, bodyValue, remove)
		out.Body = newBody
		return out, nil
	case "json":
		doc, err := parseJSONBody(req)
		if err != nil {
			return Request{}, err
		}
		tokens, err := parseJSONPathTokens(name)
		if err != nil {
			return Request{}, err
		}
		if remove {
			if _, exists, err := getJSONPathValue(doc, tokens); err == nil && !exists {
				return out, nil
			}
		}
		updated, err := setJSONPathValue(doc, tokens, value, remove)
		if err != nil {
			return Request{}, err
		}
		data, err := json.Marshal(updated)
		if err != nil {
			return Request{}, fmt.Errorf("encode JSON body: %w", err)
		}
		out.Body = string(data)
		if _, ok := out.Headers["Content-Type"]; !ok && headerKey(out.Headers, "Content-Type") == "" {
			setHeader(out.Headers, "Content-Type", "application/json")
		}
		return out, nil
	case "path":
		u, err := url.Parse(req.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return Request{}, fmt.Errorf("invalid request URL %q", req.URL)
		}
		head, query, tail := splitRawQuery(req.URL)
		out.URL = splicePath(head, value)
		if query != "" {
			out.URL += "?" + query
		}
		out.URL += tail
		return out, nil
	}
	return Request{}, fmt.Errorf("unsupported point %q", point)
}

// PointValue returns the current value at the injection point.
func PointValue(req Request, point string) (value string, exists bool, err error) {
	loc, name, err := splitPoint(point)
	if err != nil {
		return "", false, err
	}
	switch loc {
	case "query":
		u, err := url.Parse(req.URL)
		if err != nil {
			return "", false, fmt.Errorf("invalid request URL %q", req.URL)
		}
		q := u.Query()
		if !q.Has(name) {
			return "", false, nil
		}
		return q.Get(name), true, nil
	case "header":
		for k, v := range req.Headers {
			if strings.EqualFold(k, name) {
				return v, true, nil
			}
		}
		return "", false, nil
	case "cookie":
		existing := headerValue(req.Headers, "Cookie")
		val, ok := cookieHeaderValue(existing, name)
		return val, ok, nil
	case "body":
		if name == "" {
			return req.Body, true, nil
		}
		vals, err := url.ParseQuery(req.Body)
		if err != nil {
			return "", false, fmt.Errorf("parse form body: %w", err)
		}
		if !vals.Has(name) {
			return "", false, nil
		}
		return vals.Get(name), true, nil
	case "json":
		doc, err := parseJSONBody(req)
		if err != nil {
			return "", false, err
		}
		tokens, err := parseJSONPathTokens(name)
		if err != nil {
			return "", false, err
		}
		v, ok, err := getJSONPathValue(doc, tokens)
		if err != nil || !ok {
			return "", ok, err
		}
		s, err := formatJSONPointValue(v)
		return s, true, err
	case "path":
		u, err := url.Parse(req.URL)
		if err != nil {
			return "", false, fmt.Errorf("invalid request URL %q", req.URL)
		}
		return u.Path, true, nil
	}
	return "", false, fmt.Errorf("unsupported point %q", point)
}

func validCookieName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if r == '=' || r == ';' || r == ',' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func cookieHeaderValue(header, name string) (string, bool) {
	for _, piece := range strings.Split(header, ";") {
		p := strings.TrimSpace(piece)
		if p == "" {
			continue
		}
		n, v, ok := strings.Cut(p, "=")
		if ok && strings.TrimSpace(n) == name {
			return v, true
		}
	}
	return "", false
}

func setCookieHeaderValue(header, name, value string, remove bool) string {
	parts := make([]string, 0, 4)
	replaced := false
	for _, piece := range strings.Split(header, ";") {
		p := strings.TrimSpace(piece)
		if p == "" {
			continue
		}
		n, _, ok := strings.Cut(p, "=")
		if ok && strings.TrimSpace(n) == name {
			if !remove && !replaced {
				parts = append(parts, name+"="+value)
				replaced = true
			}
			continue
		}
		parts = append(parts, p)
	}
	if !remove && !replaced {
		parts = append(parts, name+"="+value)
	}
	return strings.Join(parts, "; ")
}

type jsonPathToken struct {
	key     string
	index   int
	isIndex bool
}

func parseJSONPathTokens(path string) ([]jsonPathToken, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("json path is empty")
	}
	var tokens []jsonPathToken
	for _, part := range strings.Split(path, ".") {
		if part == "" {
			continue
		}
		name := part
		rest := ""
		if i := strings.Index(part, "["); i >= 0 {
			name = part[:i]
			rest = part[i:]
		}
		if name != "" {
			tokens = append(tokens, jsonPathToken{key: name})
		}
		for rest != "" {
			if !strings.HasPrefix(rest, "[") {
				return nil, fmt.Errorf("path %q: bad index syntax", path)
			}
			end := strings.Index(rest, "]")
			if end < 0 {
				return nil, fmt.Errorf("path %q: unclosed index", path)
			}
			idx, err := strconv.Atoi(rest[1:end])
			if err != nil || idx < 0 {
				return nil, fmt.Errorf("path %q: bad index", path)
			}
			tokens = append(tokens, jsonPathToken{index: idx, isIndex: true})
			rest = rest[end+1:]
		}
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("json path is empty")
	}
	return tokens, nil
}

func parseJSONBody(req Request) (any, error) {
	ct := headerValue(req.Headers, "Content-Type")
	if ct != "" && !strings.Contains(strings.ToLower(ct), "json") {
		return nil, fmt.Errorf("json point requires a JSON content-type, got %q", ct)
	}
	if strings.TrimSpace(req.Body) == "" {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(req.Body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse JSON body: %w", err)
	}
	return doc, nil
}

func getJSONPathValue(root any, tokens []jsonPathToken) (any, bool, error) {
	cur := root
	for _, tok := range tokens {
		if tok.isIndex {
			arr, ok := cur.([]any)
			if !ok {
				return nil, false, nil
			}
			if tok.index < 0 || tok.index >= len(arr) {
				return nil, false, nil
			}
			cur = arr[tok.index]
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false, nil
		}
		next, ok := m[tok.key]
		if !ok {
			return nil, false, nil
		}
		cur = next
	}
	return cur, true, nil
}

func formatJSONPointValue(v any) (string, error) {
	switch t := v.(type) {
	case string:
		return t, nil
	case json.Number:
		return t.String(), nil
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), nil
	case bool:
		return strconv.FormatBool(t), nil
	case nil:
		return "", nil
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
}

func coerceJSONPointValue(raw string, existing any) any {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if v, ok := parseJSONRawValue(trimmed); ok {
			return v
		}
	}
	switch existing.(type) {
	case json.Number:
		if n, ok := parseJSONNumber(raw); ok {
			return n
		}
	case float64:
		if f, err := strconv.ParseFloat(strings.TrimSpace(raw), 64); err == nil {
			return f
		}
	case bool:
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "true":
			return true
		case "false":
			return false
		}
	case nil:
		if raw == "" {
			return nil
		}
	}
	return raw
}

func parseJSONRawValue(raw string) (any, bool) {
	if !json.Valid([]byte(raw)) {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	return v, true
}

func parseJSONNumber(raw string) (json.Number, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || !json.Valid([]byte(raw)) {
		return "", false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", false
	}
	n, ok := v.(json.Number)
	return n, ok
}

func setJSONPathValue(root any, tokens []jsonPathToken, raw string, remove bool) (any, error) {
	if len(tokens) == 0 {
		return coerceJSONPointValue(raw, root), nil
	}
	tok := tokens[0]
	if tok.isIndex {
		var arr []any
		switch t := root.(type) {
		case []any:
			arr = t
		case nil:
			arr = []any{}
		default:
			return nil, fmt.Errorf("json path: expected array before index %d", tok.index)
		}
		for len(arr) <= tok.index {
			arr = append(arr, nil)
		}
		if len(tokens) == 1 {
			if remove {
				arr[tok.index] = nil
			} else {
				arr[tok.index] = coerceJSONPointValue(raw, arr[tok.index])
			}
			return arr, nil
		}
		child, err := setJSONPathValue(arr[tok.index], tokens[1:], raw, remove)
		if err != nil {
			return nil, err
		}
		arr[tok.index] = child
		return arr, nil
	}
	var m map[string]any
	switch t := root.(type) {
	case map[string]any:
		m = t
	case nil:
		m = map[string]any{}
	default:
		return nil, fmt.Errorf("json path: expected object before %q", tok.key)
	}
	if len(tokens) == 1 {
		if remove {
			delete(m, tok.key)
		} else {
			m[tok.key] = coerceJSONPointValue(raw, m[tok.key])
		}
		return m, nil
	}
	child, err := setJSONPathValue(m[tok.key], tokens[1:], raw, remove)
	if err != nil {
		return nil, err
	}
	m[tok.key] = child
	return m, nil
}

// controlRequest derives the negative control for one request: the same
// request with the exploit trigger removed. By default that is the original
// captured value at the injection point, or removing the parameter/header if
// it was absent. Candidates can override with hint.negative or
// hint.negative_remove=true.
func controlRequest(req Request, point string, hint map[string]string) (Request, error) {
	if v, ok := hint["negative"]; ok {
		remove := strings.EqualFold(hint["negative_remove"], "true")
		return SetPoint(req, point, v, remove)
	}
	orig, exists, err := PointValue(req, point)
	if err != nil {
		return Request{}, err
	}
	if !exists || hint["negative_remove"] == "true" {
		return SetPoint(req, point, "", true)
	}
	// Restore the captured bytes when we have them: re-escaping the decoded
	// value can still differ from the original spelling (%2F vs /, + vs %20).
	if raw, ok := rawPointValue(req, point); ok {
		return setPointEscape(req, point, raw, false, false)
	}
	return SetPoint(req, point, orig, false)
}

// baselineControlRequest is the single-request convenience wrapper.
func baselineControlRequest(c Candidate) (Request, error) {
	req := c.Request
	if req.URL == "" && len(c.Chain) > 0 {
		steps := effectiveSteps(c)
		idx, err := targetStepIndex(c, steps)
		if err != nil {
			return Request{}, err
		}
		req = steps[idx].Request
	}
	return controlRequest(req, c.Point, c.Hint)
}
