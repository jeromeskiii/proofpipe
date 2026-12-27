package pipeline

import (
	"fmt"
	"net/url"
	"strings"
)

func cloneRequest(r Request) Request {
	out := r
	out.Headers = make(map[string]string, len(r.Headers))
	for k, v := range r.Headers {
		out.Headers[k] = v
	}
	return out
}

func splitPoint(point string) (loc, name string, err error) {
	idx := strings.Index(point, ":")
	if idx < 0 {
		if point == "path" {
			return "path", "", nil
		}
		return "", "", fmt.Errorf("point %q must be <query|header|body|path>[:<name>]", point)
	}
	loc = strings.ToLower(strings.TrimSpace(point[:idx]))
	name = strings.TrimSpace(point[idx+1:])
	switch loc {
	case "query", "header", "body":
		if name == "" {
			return "", "", fmt.Errorf("point %q is missing a parameter name", point)
		}
		return loc, name, nil
	default:
		return "", "", fmt.Errorf("unsupported point location %q in %q", loc, point)
	}
}

// SetPoint returns a copy of req with the injection point set to value, or
// removed when remove is true.
func SetPoint(req Request, point, value string, remove bool) (Request, error) {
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
		q := u.Query()
		if remove {
			q.Del(name)
		} else {
			q.Set(name, value)
		}
		u.RawQuery = q.Encode()
		out.URL = u.String()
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
	case "body":
		ct := ""
		for k, v := range out.Headers {
			if strings.EqualFold(k, "content-type") {
				ct = strings.ToLower(v)
			}
		}
		if ct != "" && !strings.Contains(ct, "application/x-www-form-urlencoded") {
			return Request{}, fmt.Errorf("body point requires application/x-www-form-urlencoded, got %q", ct)
		}
		vals, err := url.ParseQuery(req.Body)
		if err != nil {
			return Request{}, fmt.Errorf("parse form body: %w", err)
		}
		if remove {
			vals.Del(name)
		} else {
			vals.Set(name, value)
		}
		out.Body = vals.Encode()
		return out, nil
	case "path":
		u, err := url.Parse(req.URL)
		if err != nil {
			return Request{}, fmt.Errorf("invalid request URL %q", req.URL)
		}
		u.Path = value
		out.URL = u.String()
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
	case "body":
		vals, err := url.ParseQuery(req.Body)
		if err != nil {
			return "", false, fmt.Errorf("parse form body: %w", err)
		}
		if !vals.Has(name) {
			return "", false, nil
		}
		return vals.Get(name), true, nil
	case "path":
		u, err := url.Parse(req.URL)
		if err != nil {
			return "", false, fmt.Errorf("invalid request URL %q", req.URL)
		}
		return u.Path, true, nil
	}
	return "", false, fmt.Errorf("unsupported point %q", point)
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
