package pipeline

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var placeholderRe = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.:-]+)\s*\}\}`)
var encodedPlaceholderRe = regexp.MustCompile(`(?i)%7b%7b(.*?)%7d%7d`)
var placeholderExprRe = regexp.MustCompile(`^(?:urlquery:)?[A-Za-z0-9_.:-]+$`)

// effectiveSteps returns the candidate's chain, treating a single Request as a
// one-step chain.
func effectiveSteps(c Candidate) []Step {
	if len(c.Chain) > 0 {
		return cloneSteps(c.Chain)
	}
	return []Step{{Name: "request", Session: c.Session, Request: cloneRequest(c.Request)}}
}

func cloneSteps(steps []Step) []Step {
	out := make([]Step, len(steps))
	for i, s := range steps {
		out[i] = Step{
			Name:    s.Name,
			Session: s.Session,
			Request: cloneRequest(s.Request),
		}
		if len(s.Extract) > 0 {
			out[i].Extract = append([]Extract(nil), s.Extract...)
		}
	}
	return out
}

// targetStepIndex resolves Candidate.TargetStep against steps.
func targetStepIndex(c Candidate, steps []Step) (int, error) {
	if len(steps) == 0 {
		return -1, fmt.Errorf("candidate has no requests")
	}
	if err := validateChain(c, steps); err != nil {
		return -1, err
	}
	sel := strings.TrimSpace(c.TargetStep)
	if sel == "" || strings.EqualFold(sel, "last") {
		return len(steps) - 1, nil
	}
	return resolveStepSelector(sel, steps)
}

func validateChain(c Candidate, steps []Step) error {
	if c.Chain == nil {
		return nil
	}
	if c.TargetStep != "" {
		// Resolution below catches bad selectors; validateStepSelector only
		// checks syntactic validity.
		sel := strings.TrimSpace(c.TargetStep)
		if sel != "" && !strings.EqualFold(sel, "last") {
			if strings.HasPrefix(sel, "#") {
				n, err := strconv.Atoi(strings.TrimPrefix(sel, "#"))
				if err != nil || n < 1 || n > len(steps) {
					return fmt.Errorf("target_step %q out of range (%d steps)", c.TargetStep, len(steps))
				}
			}
		}
	}
	return nil
}

// resolveStepSelector resolves a step name, "#N" (1-based), or "last".
func resolveStepSelector(selector string, steps []Step) (int, error) {
	sel := strings.TrimSpace(selector)
	if sel == "" || strings.EqualFold(sel, "last") {
		return len(steps) - 1, nil
	}
	if strings.HasPrefix(sel, "#") {
		n, err := strconv.Atoi(strings.TrimPrefix(sel, "#"))
		if err != nil || n < 1 || n > len(steps) {
			return -1, fmt.Errorf("step %q out of range (%d steps)", selector, len(steps))
		}
		return n - 1, nil
	}
	for i, s := range steps {
		if s.Name == sel {
			return i, nil
		}
	}
	// Unnamed steps get implicit names step-1, step-2, ...
	if strings.HasPrefix(sel, "step-") {
		if n, err := strconv.Atoi(strings.TrimPrefix(sel, "step-")); err == nil && n >= 1 && n <= len(steps) {
			return n - 1, nil
		}
	}
	return -1, fmt.Errorf("no step named %q", selector)
}

func stepName(s Step, index int) string {
	if strings.TrimSpace(s.Name) != "" {
		return s.Name
	}
	return fmt.Sprintf("step-%d", index+1)
}

// positiveChain mutates the target step's injection point to payload.
func positiveChain(c Candidate, payload string) (Chain, error) {
	steps := effectiveSteps(c)
	idx, err := targetStepIndex(c, steps)
	if err != nil {
		return Chain{}, err
	}
	req, err := SetPoint(steps[idx].Request, c.Point, payload, false)
	if err != nil {
		return Chain{}, err
	}
	steps[idx].Request = req
	return Chain{Steps: steps}, nil
}

// negativeChain mutates the target step to remove the exploit trigger.
func negativeChain(c Candidate) (Chain, error) {
	steps := effectiveSteps(c)
	idx, err := targetStepIndex(c, steps)
	if err != nil {
		return Chain{}, err
	}
	req, err := controlRequest(steps[idx].Request, c.Point, c.Hint)
	if err != nil {
		return Chain{}, err
	}
	steps[idx].Request = req
	return Chain{Steps: steps}, nil
}

// substituteRequest replaces {{name}} placeholders in URL, headers, and body.
type chainProbe struct {
	name    string
	payload string
	mutate  bool
	control bool
}

// probeChain builds a chain with the target step replaced by one probe step
// per entry. Prefix steps stay before the probes; suffix steps follow them.
func probeChain(c Candidate, steps []Step, idx int, probes []chainProbe) (Chain, error) {
	target := steps[idx]
	out := make([]Step, 0, len(steps)+len(probes)-1)
	out = append(out, cloneSteps(steps[:idx])...)
	for _, p := range probes {
		var req Request
		var err error
		switch {
		case p.mutate:
			req, err = SetPoint(target.Request, c.Point, p.payload, false)
		case p.control:
			req, err = controlRequest(target.Request, c.Point, c.Hint)
		default:
			req = cloneRequest(target.Request)
		}
		if err != nil {
			return Chain{}, err
		}
		st := Step{Name: p.name, Session: target.Session, Request: req}
		if len(target.Extract) > 0 {
			st.Extract = append([]Extract(nil), target.Extract...)
		}
		out = append(out, st)
	}
	if idx+1 < len(steps) {
		out = append(out, cloneSteps(steps[idx+1:])...)
	}
	return Chain{Steps: out}, nil
}

func substituteRequest(req Request, vars map[string]string) (Request, error) {
	out := cloneRequest(req)
	u, err := substituteString(out.URL, vars)
	if err != nil {
		return Request{}, err
	}
	out.URL = u
	for k, v := range out.Headers {
		nv, err := substituteString(v, vars)
		if err != nil {
			return Request{}, err
		}
		out.Headers[k] = nv
	}
	if out.Body != "" {
		b, err := substituteString(out.Body, vars)
		if err != nil {
			return Request{}, err
		}
		out.Body = b
	}
	return out, nil
}

func substituteString(s string, vars map[string]string) (string, error) {
	if !strings.Contains(s, "{{") && !strings.Contains(strings.ToLower(s), "%7b") {
		return s, nil
	}
	type placeholder struct {
		start, end int
		expr       string
		encoded    bool
	}
	var matches []placeholder
	for _, m := range placeholderRe.FindAllStringSubmatchIndex(s, -1) {
		matches = append(matches, placeholder{start: m[0], end: m[1], expr: s[m[2]:m[3]]})
	}
	for _, m := range encodedPlaceholderRe.FindAllStringSubmatchIndex(s, -1) {
		raw := s[m[2]:m[3]]
		decoded, err := url.QueryUnescape(raw)
		if err != nil {
			decoded = raw
		}
		decoded = strings.TrimSpace(decoded)
		// Not every encoded {{...}} is a proof placeholder; leave template
		// expressions such as {{7*7}} for the target application.
		if !placeholderExprRe.MatchString(decoded) {
			continue
		}
		matches = append(matches, placeholder{start: m[0], end: m[1], expr: decoded, encoded: true})
	}
	if len(matches) == 0 {
		return s, nil
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].start < matches[j].start })
	var b strings.Builder
	pos := 0
	for _, m := range matches {
		if m.start < pos {
			continue
		}
		b.WriteString(s[pos:m.start])
		name := strings.TrimSpace(m.expr)
		escape := m.encoded
		if key, ok := strings.CutPrefix(name, "urlquery:"); ok {
			name = strings.TrimSpace(key)
			escape = true
		}
		v, ok := vars[name]
		if !ok {
			return "", fmt.Errorf("unresolved variable %q", name)
		}
		if escape {
			b.WriteString(url.QueryEscape(v))
		} else {
			b.WriteString(v)
		}
		pos = m.end
	}
	b.WriteString(s[pos:])
	return b.String(), nil
}

// extractValue captures one variable from a step response.
func extractValue(ex Extract, resp Response, jar http.CookieJar, rawURL string) (string, error) {
	if strings.TrimSpace(ex.Name) == "" {
		return "", fmt.Errorf("extract is missing a name")
	}
	kind := strings.ToLower(strings.TrimSpace(ex.Kind))
	if kind == "" {
		kind = "regex"
	}
	switch kind {
	case "regex":
		if ex.Pattern == "" {
			return "", fmt.Errorf("regex pattern is empty")
		}
		re, err := regexp.Compile(ex.Pattern)
		if err != nil {
			return "", fmt.Errorf("bad regex %q: %w", ex.Pattern, err)
		}
		m := re.FindStringSubmatch(resp.Body)
		if m == nil {
			return "", fmt.Errorf("pattern %q not found in body", ex.Pattern)
		}
		group := ex.Group
		if group <= 0 {
			if len(m) > 1 {
				group = 1
			} else {
				group = 0
			}
		}
		if group >= len(m) {
			return "", fmt.Errorf("regex group %d out of range", group)
		}
		val := strings.TrimSpace(m[group])
		if val == "" {
			return "", fmt.Errorf("regex %q captured an empty value", ex.Pattern)
		}
		return val, nil
	case "json":
		if ex.Pattern == "" {
			return "", fmt.Errorf("json path is empty")
		}
		var doc any
		if err := json.Unmarshal([]byte(resp.Body), &doc); err != nil {
			return "", fmt.Errorf("response is not JSON: %w", err)
		}
		return jsonPath(doc, ex.Pattern)
	case "header":
		if ex.Pattern == "" {
			return "", fmt.Errorf("header name is empty")
		}
		val := headerValue(resp.Headers, ex.Pattern)
		if val == "" {
			return "", fmt.Errorf("header %q not present", ex.Pattern)
		}
		return val, nil
	case "cookie":
		if ex.Pattern == "" {
			return "", fmt.Errorf("cookie name is empty")
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			return "", fmt.Errorf("parse step URL: %w", err)
		}
		if jar != nil {
			for _, ck := range jar.Cookies(u) {
				if ck.Name == ex.Pattern {
					return ck.Value, nil
				}
			}
		}
		return "", fmt.Errorf("cookie %q not present", ex.Pattern)
	default:
		return "", fmt.Errorf("unsupported extract kind %q", ex.Kind)
	}
}

func jsonPath(v any, path string) (string, error) {
	cur := v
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
			m, ok := cur.(map[string]any)
			if !ok {
				return "", fmt.Errorf("path %q: expected object before %q", path, name)
			}
			next, ok := m[name]
			if !ok {
				return "", fmt.Errorf("path %q: key %q not found", path, name)
			}
			cur = next
		}
		for rest != "" {
			if !strings.HasPrefix(rest, "[") {
				return "", fmt.Errorf("path %q: bad index syntax", path)
			}
			end := strings.Index(rest, "]")
			if end < 0 {
				return "", fmt.Errorf("path %q: unclosed index", path)
			}
			idx, err := strconv.Atoi(rest[1:end])
			if err != nil {
				return "", fmt.Errorf("path %q: bad index", path)
			}
			arr, ok := cur.([]any)
			if !ok || idx < 0 || idx >= len(arr) {
				return "", fmt.Errorf("path %q: index %d out of range", path, idx)
			}
			cur = arr[idx]
			rest = rest[end+1:]
		}
	}
	switch t := cur.(type) {
	case string:
		return strings.TrimSpace(t), nil
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), nil
	case bool:
		return strconv.FormatBool(t), nil
	case nil:
		return "", fmt.Errorf("path %q is null", path)
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
}
