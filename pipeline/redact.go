package pipeline

import (
	"net/url"
	"sort"
	"strings"
)

// redactFinding masks credentials before findings are returned, printed, or
// persisted. Sensitive headers are replaced entirely; known secret values and
// credentials from evidence URLs are masked in summaries, checks, and evidence.
func redactFinding(f *Finding, secrets []string, requests ...Request) {
	if f == nil {
		return
	}
	values := append([]string(nil), secrets...)
	for _, req := range requests {
		collectURLSecrets(req.URL, func(s string) { values = append(values, s) })
	}
	for _, ev := range f.Evidence {
		collectURLSecrets(ev.Request.URL, func(s string) { values = append(values, s) })
	}
	variants := secretVariants(values)
	for _, field := range []*string{&f.ID, &f.CandidateID, &f.Class, &f.Title, &f.Severity, &f.Stack, &f.Point, &f.Reason, &f.Payload} {
		*field = redactString(*field, variants)
	}
	for _, checks := range [][]Check{f.PositiveChecks, f.NegativeChecks} {
		for i := range checks {
			c := &checks[i]
			for _, field := range []*string{&c.Value, &c.Step, &c.OtherStep, &c.Target, &c.Command} {
				*field = redactString(*field, variants)
			}
			for j := range c.Ignore {
				c.Ignore[j] = redactString(c.Ignore[j], variants)
			}
		}
	}
	for i := range f.Evidence {
		ev := &f.Evidence[i]
		ev.Step = redactString(ev.Step, variants)
		ev.Request.URL = redactString(ev.Request.URL, variants)
		ev.Request.Body = redactString(ev.Request.Body, variants)
		ev.Request.Headers = redactHeaders(ev.Request.Headers, variants)
		ev.Response.Body = redactString(ev.Response.Body, variants)
		ev.Response.Headers = redactHeaders(ev.Response.Headers, variants)
	}
}

// collectURLSecrets also recognizes literal URL credentials, which do not
// pass through environment interpolation. Keep both decoded and captured query
// values so the original percent-escape spelling is masked too.
func collectURLSecrets(raw string, collect func(string)) {
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	if u.User != nil {
		collect(u.User.Username())
		if password, ok := u.User.Password(); ok {
			collect(password)
		}
		// Userinfo is decoded by net/url, losing noncanonical spellings such
		// as %61 and lowercase escapes. Retain those captured bytes as well.
		if _, authority, ok := strings.Cut(raw, "//"); ok {
			if end := strings.IndexAny(authority, "/?#"); end >= 0 {
				authority = authority[:end]
			}
			if end := strings.LastIndexByte(authority, '@'); end >= 0 {
				username, password, hasPassword := strings.Cut(authority[:end], ":")
				collect(username)
				if hasPassword {
					collect(password)
				}
			}
		}
	}
	for _, pair := range strings.Split(u.RawQuery, "&") {
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		key, err := url.QueryUnescape(key)
		if err != nil || !sensitiveURLParameter(key) {
			continue
		}
		collect(value)
		if decoded, err := url.QueryUnescape(value); err == nil {
			collect(decoded)
		}
	}
}

func sensitiveURLParameter(name string) bool {
	if sensitiveHeader(name) {
		return true
	}
	switch strings.ToLower(name) {
	case "key", "api_key", "access_key", "credential", "signature", "sig", "x-amz-credential", "x-amz-signature":
		return true
	}
	return false
}

func secretVariants(secrets []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s == "" || seen[s] {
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
		add(url.QueryEscape(s))
		add(url.PathEscape(s))
		add(strings.ReplaceAll(url.QueryEscape(s), "+", "%20"))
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
