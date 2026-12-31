package pipeline

import (
	"net/url"
	"strings"
)

// IsSandboxHost reports whether a hostname is the Docker host gateway name used
// inside the Strix sandbox.
func IsSandboxHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if i := strings.IndexByte(h, ':'); i >= 0 && !strings.Contains(h, "]") {
		h = h[:i]
	}
	return h == "host.docker.internal"
}

// MapSandboxHostURL rewrites host.docker.internal to 127.0.0.1 so replays run
// from the host reach a target that was exposed to the Strix sandbox. Other
// URLs are returned unchanged.
func MapSandboxHostURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.Contains(strings.ToLower(trimmed), "host.docker.internal") {
		return raw
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || !IsSandboxHost(u.Hostname()) {
		return raw
	}
	port := u.Port()
	if port != "" {
		u.Host = "127.0.0.1:" + port
	} else {
		u.Host = "127.0.0.1"
	}
	return u.String()
}

// MapSandboxHosts rewrites host.docker.internal in a candidate's request and
// chain request URLs to 127.0.0.1. It reports whether anything changed.
func MapSandboxHosts(c *Candidate) bool {
	if c == nil {
		return false
	}
	changed := false
	rewrite := func(req *Request) {
		if next := MapSandboxHostURL(req.URL); next != req.URL {
			req.URL = next
			changed = true
		}
	}
	rewrite(&c.Request)
	for i := range c.Chain {
		rewrite(&c.Chain[i].Request)
	}
	return changed
}
