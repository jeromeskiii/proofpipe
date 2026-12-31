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
// an optional login request or login chain whose Set-Cookie values are
// harvested once per run. Sessions may define named profiles under sessions
// for multi-identity proof chains.
type Session struct {
	Headers    map[string]string   `json:"headers,omitempty"`
	Cookies    map[string]string   `json:"cookies,omitempty"`
	UserAgent  string              `json:"user_agent,omitempty"`
	Login      *Request            `json:"login,omitempty"`
	LoginChain []Step              `json:"login_chain,omitempty"`
	Sessions   map[string]*Session `json:"sessions,omitempty"`
	UpdatedAt  string              `json:"updated_at,omitempty"`
	// Prepared means auth was already bootstrapped (for example by an
	// environment with a session cache). The login recipe is kept so a 401
	// replay can re-authenticate.
	Prepared bool `json:"-"`

	mu      sync.RWMutex
	authGen uint64
	// harvestedCookies tracks only server-issued values, separately from static
	// auth inputs. It is never populated merely by loading a session file.
	harvestedCookies map[string]string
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

func (s *Session) hasLogin() bool {
	return s != nil && (s.Login != nil || len(s.LoginChain) > 0)
}

func (s *Session) isPrepared() bool {
	if s == nil {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Prepared
}

func (s *Session) authGeneration() uint64 {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.authGen
}

// Bootstrap runs the session's login request or login chain and merges any
// cookies it set into the session. Safe to call when no login is configured.
func (s *Session) Bootstrap(ctx context.Context, client *http.Client, timeout time.Duration) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bootstrapLocked(ctx, client, timeout)
}

// refreshAfter re-authenticates only if the session has not already been
// refreshed since seenGen. It is used when concurrent workers hit 401 together.
func (s *Session) refreshAfter(ctx context.Context, client *http.Client, timeout time.Duration, seenGen uint64) error {
	if s == nil || !s.hasLogin() {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.authGen != seenGen {
		return nil
	}
	return s.bootstrapLocked(ctx, client, timeout)
}

func (s *Session) bootstrapLocked(ctx context.Context, client *http.Client, timeout time.Duration) error {
	if s.Login == nil && len(s.LoginChain) == 0 {
		s.Prepared = true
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
	}
	c.Jar = rj

	rctx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		rctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	if len(s.LoginChain) > 0 {
		if err := s.runLoginChainLocked(rctx, c, jar); err != nil {
			return err
		}
	} else {
		if err := s.runLoginRequestLocked(rctx, c); err != nil {
			return err
		}
	}

	if s.Cookies == nil {
		s.Cookies = map[string]string{}
	}
	if s.harvestedCookies == nil {
		s.harvestedCookies = map[string]string{}
	}
	now := time.Now()
	rj.mu.Lock()
	for _, ck := range rj.seen {
		expired := ck.MaxAge < 0 || (!ck.Expires.IsZero() && !ck.Expires.After(now))
		if expired {
			delete(s.Cookies, ck.Name)
			delete(s.harvestedCookies, ck.Name)
			continue
		}
		s.Cookies[ck.Name] = ck.Value
		s.harvestedCookies[ck.Name] = ck.Value
	}
	rj.mu.Unlock()
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.Prepared = true
	s.authGen++
	return nil
}

func (s *Session) runLoginRequestLocked(ctx context.Context, client *http.Client) error {
	login := *s.Login
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(defaultStr(login.Method, http.MethodGet)), login.URL, strings.NewReader(login.Body))
	if err != nil {
		return fmt.Errorf("session login request: %w", err)
	}
	applyModelHeaders(req, s.Headers)
	applyModelHeaders(req, login.Headers)
	if s.UserAgent != "" && req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", s.UserAgent)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("session login: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("session login returned status %d", resp.StatusCode)
	}
	return nil
}

func (s *Session) runLoginChainLocked(ctx context.Context, client *http.Client, jar http.CookieJar) error {
	vars := map[string]string{}
	for i, step := range s.LoginChain {
		reqModel, err := substituteRequest(step.Request, vars)
		if err != nil {
			return fmt.Errorf("session login step %d: %w", i+1, err)
		}
		merged := cloneRequest(reqModel)
		if merged.Headers == nil {
			merged.Headers = map[string]string{}
		}
		for k, v := range s.Headers {
			if !hasHeader(merged.Headers, k) {
				merged.Headers[k] = v
			}
		}
		if s.UserAgent != "" && !hasHeader(merged.Headers, "User-Agent") {
			merged.Headers["User-Agent"] = s.UserAgent
		}
		method := strings.ToUpper(defaultStr(merged.Method, http.MethodGet))
		hreq, err := http.NewRequestWithContext(ctx, method, merged.URL, strings.NewReader(merged.Body))
		if err != nil {
			return fmt.Errorf("session login step %d request: %w", i+1, err)
		}
		applyModelHeaders(hreq, merged.Headers)
		if hreq.Header.Get("User-Agent") == "" {
			hreq.Header.Set("User-Agent", "proofpipe/0.1")
		}
		resp, err := client.Do(hreq)
		if err != nil {
			return fmt.Errorf("session login step %d: %w", i+1, err)
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		resp.Body.Close()
		if rerr != nil {
			return fmt.Errorf("session login step %d: read body: %w", i+1, rerr)
		}
		if resp.StatusCode >= 400 {
			return fmt.Errorf("session login step %d returned status %d", i+1, resp.StatusCode)
		}
		modelResp := Response{Status: resp.StatusCode, Headers: flattenHeaders(resp.Header), Body: string(data)}
		for _, ex := range step.Extract {
			val, xerr := extractValue(ex, modelResp, jar, merged.URL)
			if xerr != nil {
				if ex.Optional {
					continue
				}
				return fmt.Errorf("session login step %d extract %q: %w", i+1, ex.Name, xerr)
			}
			vars[ex.Name] = val
		}
	}
	return nil
}

func applyModelHeaders(hreq *http.Request, headers map[string]string) {
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			hreq.Host = v
			continue
		}
		hreq.Header.Set(k, v)
	}
}

func cloneSession(s *Session) *Session {
	if s == nil {
		return nil
	}
	out := &Session{
		Headers:          cloneStringMap(s.Headers),
		Cookies:          cloneStringMap(s.Cookies),
		UserAgent:        s.UserAgent,
		UpdatedAt:        s.UpdatedAt,
		Prepared:         s.Prepared,
		harvestedCookies: cloneStringMap(s.harvestedCookies),
	}
	if s.Login != nil {
		req := cloneRequest(*s.Login)
		out.Login = &req
	}
	if len(s.LoginChain) > 0 {
		out.LoginChain = cloneSteps(s.LoginChain)
	}
	if len(s.Sessions) > 0 {
		out.Sessions = make(map[string]*Session, len(s.Sessions))
		for name, prof := range s.Sessions {
			out.Sessions[name] = cloneSession(prof)
		}
	}
	return out
}

func (s *Session) snapshotCookies() map[string]string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneStringMap(s.Cookies)
}

// MergeSessions returns a copy of base with over layered on top. Either may be
// nil.
func MergeSessions(base, over *Session) *Session {
	out := &Session{}
	mergeInto := func(s *Session, layer int) {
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
			delete(out.harvestedCookies, k)
			if harvested, ok := s.harvestedCookies[k]; ok && harvested == v {
				if out.harvestedCookies == nil {
					out.harvestedCookies = map[string]string{}
				}
				out.harvestedCookies[k] = v
			}
		}
		if s.UserAgent != "" {
			out.UserAgent = s.UserAgent
		}
		if s.Login != nil {
			req := cloneRequest(*s.Login)
			out.Login = &req
		}
		if len(s.LoginChain) > 0 {
			out.LoginChain = cloneSteps(s.LoginChain)
		}
		if len(s.Sessions) > 0 {
			if out.Sessions == nil {
				out.Sessions = make(map[string]*Session, len(s.Sessions))
			}
			for name, prof := range s.Sessions {
				if existing, ok := out.Sessions[name]; ok {
					out.Sessions[name] = MergeSessions(existing, prof)
				} else {
					out.Sessions[name] = cloneSession(prof)
				}
			}
		}
		if s.UpdatedAt != "" {
			out.UpdatedAt = s.UpdatedAt
		}
		if s.Prepared {
			out.Prepared = true
		} else if layer == 2 && (s.Login != nil || len(s.LoginChain) > 0) {
			// An overlay with its own login recipe must be bootstrapped.
			out.Prepared = false
		}
	}
	mergeInto(base, 1)
	mergeInto(over, 2)
	return out
}

// Apply merges the session's default headers and cookies into a request
// without overwriting values already present in the captured request.
func (s *Session) Apply(req Request) Request {
	if s == nil {
		return req
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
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
