package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Session supplies auth state for real targets: default headers, cookies, and
// an optional login request whose Set-Cookie values are harvested once per run.
type Session struct {
	Headers   map[string]string `json:"headers,omitempty"`
	Cookies   map[string]string `json:"cookies,omitempty"`
	UserAgent string            `json:"user_agent,omitempty"`
	Login     *Request          `json:"login,omitempty"`
	UpdatedAt string            `json:"updated_at,omitempty"`
}

// LoadSession reads a session JSON file.
func LoadSession(path string) (*Session, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse session %s: %w", path, err)
	}
	return &s, nil
}

type recordingJar struct {
	base http.CookieJar
	mu   sync.Mutex
	seen []*http.Cookie
}

func (j *recordingJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	for _, c := range cookies {
		j.seen = append(j.seen, c)
	}
	j.mu.Unlock()
	j.base.SetCookies(u, cookies)
}

func (j *recordingJar) Cookies(u *url.URL) []*http.Cookie {
	return j.base.Cookies(u)
}

// Bootstrap runs the session's login request once and merges any cookies it
// set into the session. Safe to call when Login is nil.
func (s *Session) Bootstrap(ctx context.Context, client *http.Client, timeout time.Duration) error {
	if s == nil || s.Login == nil {
		return nil
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	rj := &recordingJar{base: jar}
	c := &http.Client{}
	if client != nil {
		*c = *client
	} else {
		c = &http.Client{}
	}
	c.Jar = rj

	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(defaultStr(s.Login.Method, http.MethodGet)), s.Login.URL, strings.NewReader(s.Login.Body))
	if err != nil {
		return fmt.Errorf("session login request: %w", err)
	}
	for k, v := range s.Headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	for k, v := range s.Login.Headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	if s.UserAgent != "" && req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", s.UserAgent)
	}

	rctx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		rctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	resp, err := c.Do(req.WithContext(rctx))
	if err != nil {
		return fmt.Errorf("session login: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("session login returned status %d", resp.StatusCode)
	}

	if s.Cookies == nil {
		s.Cookies = map[string]string{}
	}
	now := time.Now()
	rj.mu.Lock()
	for _, ck := range rj.seen {
		expired := ck.MaxAge < 0 || (!ck.Expires.IsZero() && !ck.Expires.After(now))
		if expired {
			delete(s.Cookies, ck.Name)
			continue
		}
		s.Cookies[ck.Name] = ck.Value
	}
	rj.mu.Unlock()
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return nil
}

// MergeSessions returns a copy of base with over layered on top. Either may be
// nil.
func MergeSessions(base, over *Session) *Session {
	out := &Session{}
	copyInto := func(s *Session) {
		if s == nil {
			return
		}
		if out.Headers == nil && len(s.Headers) > 0 {
			out.Headers = map[string]string{}
		}
		for k, v := range s.Headers {
			setHeader(out.Headers, k, v)
		}
		if out.Cookies == nil && len(s.Cookies) > 0 {
			out.Cookies = map[string]string{}
		}
		for k, v := range s.Cookies {
			out.Cookies[k] = v
		}
		if s.UserAgent != "" {
			out.UserAgent = s.UserAgent
		}
		if s.Login != nil {
			req := cloneRequest(*s.Login)
			out.Login = &req
		}
		if s.UpdatedAt != "" {
			out.UpdatedAt = s.UpdatedAt
		}
	}
	copyInto(base)
	copyInto(over)
	return out
}

// Apply merges the session's default headers and cookies into a request
// without overwriting values already present in the captured request.
func (s *Session) Apply(req Request) Request {
	if s == nil {
		return req
	}
	out := cloneRequest(req)
	if out.Headers == nil {
		out.Headers = map[string]string{}
	}
	for k, v := range s.Headers {
		if !hasHeader(out.Headers, k) {
			out.Headers[k] = v
		}
	}
	if s.UserAgent != "" && !hasHeader(out.Headers, "User-Agent") {
		out.Headers["User-Agent"] = s.UserAgent
	}
	if len(s.Cookies) > 0 {
		existing := headerValue(out.Headers, "Cookie")
		setHeader(out.Headers, "Cookie", mergeCookieHeader(existing, s.Cookies))
	}
	return out
}

func defaultStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func hasHeader(h map[string]string, name string) bool {
	return headerKey(h, name) != ""
}

func headerKey(h map[string]string, name string) string {
	for k := range h {
		if strings.EqualFold(k, name) {
			return k
		}
	}
	return ""
}

func headerValue(h map[string]string, name string) string {
	if k := headerKey(h, name); k != "" {
		return h[k]
	}
	return ""
}

func setHeader(h map[string]string, name, value string) {
	if k := headerKey(h, name); k != "" && k != name {
		delete(h, k)
	}
	h[name] = value
}

// mergeCookieHeader adds cookies to an existing Cookie header, keeping
// existing values and sorting added names for deterministic requests.
func mergeCookieHeader(existing string, cookies map[string]string) string {
	have := map[string]bool{}
	parts := []string{}
	for _, piece := range strings.Split(existing, ";") {
		p := strings.TrimSpace(piece)
		if p == "" {
			continue
		}
		parts = append(parts, p)
		if name, _, ok := strings.Cut(p, "="); ok {
			have[strings.TrimSpace(name)] = true
		}
	}
	names := make([]string, 0, len(cookies))
	for name := range cookies {
		if !have[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		parts = append(parts, name+"="+cookies[name])
	}
	return strings.Join(parts, "; ")
}
