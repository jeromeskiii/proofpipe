package pipeline

import (
	"net/url"
	"sort"
	"strings"
)

// redactFinding masks credentials in persisted evidence. Sensitive header
// values are replaced entirely; known secret values (for example values
// interpolated into an environment) are masked anywhere they appear in
// request/response headers, URLs, bodies, or response bodies.
func redactFinding(f *Finding, secrets []string) {
	if f == nil {
		return
	}
	variants := secretVariants(secrets)
	for i := range f.Evidence {
		ev := &f.Evidence[i]
		ev.Request.URL = redactString(ev.Request.URL, variants)
		ev.Request.Body = redactString(ev.Request.Body, variants)
		ev.Request.Headers = redactHeaders(ev.Request.Headers, variants)
		ev.Response.Body = redactString(ev.Response.Body, variants)
		ev.Response.Headers = redactHeaders(ev.Response.Headers, variants)
	}
}

func secretVariants(secrets []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if len(s) < 3 || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, s := range secrets {
		if strings.TrimSpace(s) == "" {
			continue
		}
		add(s)
		if esc := url.QueryEscape(s); esc != s {
			add(esc)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func redactString(s string, variants []string) string {
	for _, v := range variants {
		s = strings.ReplaceAll(s, v, "[REDACTED]")
	}
	return s
}

func sensitiveHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"x-api-key", "api-key", "x-auth-token", "x-access-token", "x-token", "x-csrf-token":
		return true
	}
	return strings.Contains(n, "secret") || strings.Contains(n, "password") ||
		strings.Contains(n, "token") || strings.Contains(n, "api-key") || strings.Contains(n, "apikey")
}

func redactHeaders(in map[string]string, variants []string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if sensitiveHeader(k) {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = redactString(v, variants)
	}
	return out
}
