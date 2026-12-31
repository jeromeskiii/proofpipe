package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Environment is a reusable, per-target profile stored in its own directory.
// The directory contains environment.json plus auto-managed state:
// session.json (cached auth), state.json (lifecycle), recipes.json, runs/, and
// target.log for started processes.
type Environment struct {
	Name            string            `json:"name"`
	BaseURL         string            `json:"base_url"`
	AllowedHosts    []string          `json:"allowed_hosts,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	Cookies         map[string]string `json:"cookies,omitempty"`
	UserAgent       string            `json:"user_agent,omitempty"`
	Login           *Request          `json:"login,omitempty"`
	LoginChain      []Step            `json:"login_chain,omitempty"`
	Insecure        bool              `json:"insecure,omitempty"`
	Proxy           string            `json:"proxy,omitempty"`
	Timeout         string            `json:"timeout,omitempty"`
	HealthURL       string            `json:"health_url,omitempty"`
	HealthTimeout   string            `json:"health_timeout,omitempty"`
	SessionTTL      string            `json:"session_ttl,omitempty"`
	Workers         int               `json:"workers,omitempty"`
	CallbackListen  string            `json:"callback_listen,omitempty"`
	CallbackBaseURL string            `json:"callback_url,omitempty"`
	Hooks           EnvHooks          `json:"hooks,omitempty"`

	// Dir is the resolved environment directory (not serialized).
	Dir string `json:"-"`
	// SecretValues holds values expanded from ${VAR} references, so evidence
	// redaction can mask them. Not serialized.
	SecretValues []string `json:"-"`
}

// EnvHooks are lifecycle commands for a target environment.
type EnvHooks struct {
	Setup    *Hook `json:"setup,omitempty"`    // provision/seed once from cold
	Start    *Hook `json:"start,omitempty"`    // long-running target process; stopped by env down
	Snapshot *Hook `json:"snapshot,omitempty"` // after setup/start/login
	Restore  *Hook `json:"restore,omitempty"`  // before every chain attempt
	Teardown *Hook `json:"teardown,omitempty"` // on env down
}

// Hook is a shell command run with the environment directory as cwd.
type Hook struct {
	Command string            `json:"command"`
	Dir     string            `json:"dir,omitempty"`
	Timeout string            `json:"timeout,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

// EnvState is persisted in state.json.
type EnvState struct {
	Status         string `json:"status"` // up or down
	PID            int    `json:"pid,omitempty"`
	PIDFingerprint string `json:"pid_fingerprint,omitempty"`
	StartedAt      string `json:"started_at,omitempty"`
}

// UpResult describes the outcome of Environment.Up.
type UpResult struct {
	AlreadyUp   bool
	StartedByUs bool
	PID         int
	Session     *Session
}

// EnvStatus summarizes an environment for `env status`.
type EnvStatus struct {
	Name             string `json:"name"`
	Dir              string `json:"dir"`
	BaseURL          string `json:"base_url"`
	Status           string `json:"status"`
	Healthy          bool   `json:"healthy"`
	PID              int    `json:"pid,omitempty"`
	SessionCached    bool   `json:"session_cached"`
	SessionUpdatedAt string `json:"session_updated_at,omitempty"`
	Recipes          int    `json:"recipes"`
	Runs             int    `json:"runs"`
}

// LoadEnvironment loads environment.json from a directory or file path.
func LoadEnvironment(path string) (*Environment, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	file := path
	dir := path
	if info.IsDir() {
		file = filepath.Join(path, "environment.json")
	} else {
		dir = filepath.Dir(path)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var e Environment
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("parse environment: %w", err)
	}
	if err := e.expandSecrets(); err != nil {
		return nil, err
	}
	e.Dir = absDir
	if e.Name == "" {
		e.Name = filepath.Base(absDir)
	}
	if strings.TrimSpace(e.BaseURL) == "" {
		return nil, fmt.Errorf("environment needs base_url")
	}
	e.BaseURL = strings.TrimRight(e.BaseURL, "/")
	u, err := url.Parse(e.BaseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid base_url %q", e.BaseURL)
	}
	if len(e.AllowedHosts) == 0 {
		// Default to the exact host:port origin, not the whole hostname.
		e.AllowedHosts = []string{u.Host}
	}
	if e.Login != nil && strings.HasPrefix(e.Login.URL, "/") {
		e.Login.URL = e.BaseURL + e.Login.URL
	}
	for i := range e.LoginChain {
		if strings.HasPrefix(e.LoginChain[i].Request.URL, "/") {
			e.LoginChain[i].Request.URL = e.BaseURL + e.LoginChain[i].Request.URL
		}
	}
	if strings.HasPrefix(e.HealthURL, "/") {
		e.HealthURL = e.BaseURL + e.HealthURL
	}
	if _, err := parseDur(e.Timeout, 10*time.Second); err != nil {
		return nil, fmt.Errorf("timeout: %w", err)
	}
	if _, err := parseDur(e.HealthTimeout, 15*time.Second); err != nil {
		return nil, fmt.Errorf("health_timeout: %w", err)
	}
	if _, err := parseDur(e.SessionTTL, time.Hour); err != nil {
		return nil, fmt.Errorf("session_ttl: %w", err)
	}
	return &e, nil
}

var envRefRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func expandEnvRefs(s string) (string, error) {
	return expandEnvRefsCollect(s, nil)
}

func expandEnvRefsCollect(s string, collect func(string)) (string, error) {
	var missing string
	out := envRefRe.ReplaceAllStringFunc(s, func(match string) string {
		name := match[2 : len(match)-1]
		v, ok := os.LookupEnv(name)
		if !ok && missing == "" {
			missing = name
		}
		if containing := v != "" && collect != nil; containing {
			collect(v)
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("environment references unset variable ${%s}", missing)
	}
	return out, nil
}

func expandEnvMapCollect(m map[string]string, collect func(string)) error {
	for k, v := range m {
		ev, err := expandEnvRefsCollect(v, collect)
		if err != nil {
			return err
		}
		m[k] = ev
	}
	return nil
}

func expandEnvRequestCollect(r *Request, collect func(string)) error {
	if r == nil {
		return nil
	}
	var err error
	if r.URL, err = expandEnvRefsCollect(r.URL, collect); err != nil {
		return err
	}
	if r.Body, err = expandEnvRefsCollect(r.Body, collect); err != nil {
		return err
	}
	return expandEnvMapCollect(r.Headers, collect)
}

func (e *Environment) expandSecrets() error {
	seen := map[string]bool{}
	var values []string
	collect := func(v string) {
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		values = append(values, v)
	}
	for _, field := range []*string{&e.BaseURL, &e.HealthURL, &e.Proxy, &e.UserAgent, &e.CallbackBaseURL} {
		v, err := expandEnvRefsCollect(*field, collect)
		if err != nil {
			return err
		}
		*field = v
	}
	if err := expandEnvMapCollect(e.Headers, collect); err != nil {
		return err
	}
	if err := expandEnvMapCollect(e.Cookies, collect); err != nil {
		return err
	}
	if err := expandEnvRequestCollect(e.Login, collect); err != nil {
		return err
	}
	for i := range e.LoginChain {
		if err := expandEnvRequestCollect(&e.LoginChain[i].Request, collect); err != nil {
			return err
		}
	}
	for _, h := range []*Hook{e.Hooks.Setup, e.Hooks.Start, e.Hooks.Snapshot, e.Hooks.Restore, e.Hooks.Teardown} {
		if h == nil {
			continue
		}
		var err error
		if h.Dir, err = expandEnvRefs(h.Dir); err != nil {
			return err
		}
		if err := expandEnvMapCollect(h.Env, collect); err != nil {
			return err
		}
	}
	for _, raw := range []string{e.BaseURL, e.HealthURL, e.Proxy, e.CallbackBaseURL} {
		collectURLSecrets(raw, collect)
	}
	if e.Login != nil {
		collectURLSecrets(e.Login.URL, collect)
	}
	for _, step := range e.LoginChain {
		collectURLSecrets(step.Request.URL, collect)
	}
	e.SecretValues = values
	return nil
}

func parseDur(s string, def time.Duration) (time.Duration, error) {
	if strings.TrimSpace(s) == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("bad duration %q", s)
	}
	return d, nil
}

func (e *Environment) timeoutDuration() (time.Duration, error) {
	return parseDur(e.Timeout, 10*time.Second)
}

// Client builds the replay client from the environment's TLS/proxy settings.
func (e *Environment) Client() (*http.Client, error) {
	return NewHTTPClient(e.Insecure, e.Proxy)
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (h *Hook) workDir(baseDir string) string {
	if h.Dir == "" {
		return baseDir
	}
	if filepath.IsAbs(h.Dir) || baseDir == "" {
		return h.Dir
	}
	return filepath.Join(baseDir, h.Dir)
}

func hookVars(envDir, name, baseURL string) []string {
	return []string{
		"PROOFPIPE_ENV_NAME=" + name,
		"PROOFPIPE_ENV_DIR=" + envDir,
		"PROOFPIPE_BASE_URL=" + baseURL,
	}
}

func (h *Hook) shellEnv(baseDir, name, baseURL string) []string {
	env := append(os.Environ(), hookVars(baseDir, name, baseURL)...)
	for k, v := range h.Env {
		env = append(env, k+"="+v)
	}
	return env
}

func (h *Hook) run(ctx context.Context, baseDir, name, baseURL string) error {
	if h == nil || strings.TrimSpace(h.Command) == "" {
		return nil
	}
	d, err := parseDur(h.Timeout, 30*time.Second)
	if err != nil {
		return err
	}
	rctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	cmd := exec.CommandContext(rctx, "sh", "-c", h.Command)
	cmd.Dir = h.workDir(baseDir)
	cmd.Env = h.shellEnv(baseDir, name, baseURL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if rctx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("hook %q timed out after %s: %s", h.Command, d, msg)
		}
		if msg != "" {
			return fmt.Errorf("hook %q failed: %w: %s", h.Command, err, msg)
		}
		return fmt.Errorf("hook %q failed: %w", h.Command, err)
	}
	return nil
}

func (h *Hook) start(baseDir, name, baseURL, logPath string) (int, error) {
	if h == nil || strings.TrimSpace(h.Command) == "" {
		return 0, fmt.Errorf("empty start hook")
	}
	cmd := exec.Command("sh", "-c", h.Command)
	cmd.Dir = h.workDir(baseDir)
	cmd.Env = h.shellEnv(baseDir, name, baseURL)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return 0, err
	}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	configureProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return 0, err
	}
	pid := cmd.Process.Pid
	// Reap the child when it exits instead of leaving a zombie until this
	// process ends. Wait is safe in the background; Down kills it explicitly.
	go func() { _ = cmd.Wait() }()
	_ = logFile.Close()
	return pid, nil
}

func tailFile(path string, max int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(data) > max {
		data = data[len(data)-max:]
	}
	return strings.TrimSpace(string(data))
}

func (e *Environment) statePath() string   { return filepath.Join(e.Dir, "state.json") }
func (e *Environment) sessionPath() string { return filepath.Join(e.Dir, "session.json") }

func (e *Environment) clearSessionCache() error {
	err := os.Remove(e.sessionPath())
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (e *Environment) readState() EnvState {
	data, err := os.ReadFile(e.statePath())
	if err != nil {
		return EnvState{}
	}
	var st EnvState
	_ = json.Unmarshal(data, &st)
	return st
}

func (e *Environment) writeState(st EnvState) error {
	return (&Store{Dir: e.Dir}).WriteJSON("state.json", st)
}

// isHealthy checks health_url (2xx/3xx) or, when unset, base_url (any HTTP
// response means the target is reachable).
func (e *Environment) isHealthy(ctx context.Context) bool {
	client, err := e.Client()
	if err != nil {
		return false
	}
	return e.isHealthyWithClient(ctx, client)
}

func (e *Environment) isHealthyWithClient(ctx context.Context, client *http.Client) bool {
	target := e.HealthURL
	requireOK := target != ""
	if target == "" {
		target = e.BaseURL
	}
	if target == "" {
		return false
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, target, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if requireOK {
		return resp.StatusCode >= 200 && resp.StatusCode < 400
	}
	return true
}

func (e *Environment) waitHealthy(ctx context.Context) error {
	timeout, err := parseDur(e.HealthTimeout, 15*time.Second)
	if err != nil {
		return err
	}
	client, err := e.Client()
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for {
		if e.isHealthyWithClient(ctx, client) {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("target not healthy after %s", timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Versioned separately from Session: older cache files mixed static and
// harvested cookies and cannot safely supply cookie provenance.
const sessionCacheVersion = 1

type sessionCache struct {
	Version   int               `json:"cache_version"`
	Cookies   map[string]string `json:"cookies,omitempty"`
	UpdatedAt string            `json:"updated_at,omitempty"`
}

func (e *Environment) loadFreshSession() *Session {
	data, err := os.ReadFile(e.sessionPath())
	if err != nil {
		return nil
	}
	var s sessionCache
	if err := json.Unmarshal(data, &s); err != nil || s.Version != sessionCacheVersion {
		return nil
	}
	ttl, err := parseDur(e.SessionTTL, time.Hour)
	if err != nil || ttl <= 0 || s.UpdatedAt == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s.UpdatedAt)
	if err != nil {
		return nil
	}
	if time.Since(t) > ttl {
		return nil
	}
	return &Session{
		Cookies: cloneStringMap(s.Cookies), UpdatedAt: s.UpdatedAt,
		harvestedCookies: cloneStringMap(s.Cookies),
	}
}

// SaveSession persists only server-issued cookies and their timestamp in a
// versioned 0600 cache. Static headers, cookies, and login inputs are excluded;
// harvested authentication cookies remain sensitive plaintext.
func (e *Environment) SaveSession(s *Session) error {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	cache := sessionCache{Version: sessionCacheVersion, UpdatedAt: s.UpdatedAt}
	for name, value := range s.harvestedCookies {
		if current, ok := s.Cookies[name]; ok && current == value {
			if cache.Cookies == nil {
				cache.Cookies = map[string]string{}
			}
			cache.Cookies[name] = value
		}
	}
	s.mu.RUnlock()
	data, err := json.MarshalIndent(&cache, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := e.sessionPath()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// PrepareSession builds the auth state for a run: env headers/cookies plus
// fresh cached cookies, or runs the login request once and caches the result.
func (e *Environment) PrepareSession(ctx context.Context) (*Session, error) {
	return e.prepareSession(ctx, true)
}

func (e *Environment) prepareSession(ctx context.Context, allowCache bool) (*Session, error) {
	sess := &Session{
		Headers:   cloneStringMap(e.Headers),
		Cookies:   cloneStringMap(e.Cookies),
		UserAgent: e.UserAgent,
	}
	if e.Login != nil {
		login := *e.Login
		login.Headers = cloneStringMap(e.Login.Headers)
		sess.Login = &login
	}
	if len(e.LoginChain) > 0 {
		sess.LoginChain = cloneSteps(e.LoginChain)
	}
	if allowCache {
		if cached := e.loadFreshSession(); cached != nil {
			if sess.Cookies == nil {
				sess.Cookies = map[string]string{}
			}
			for k, v := range cached.Cookies {
				sess.Cookies[k] = v
			}
			sess.UpdatedAt = cached.UpdatedAt
			sess.harvestedCookies = cloneStringMap(cached.harvestedCookies)
			// Keep Login/LoginChain so a 401 replay can re-authenticate.
			sess.Prepared = true
			return sess, nil
		}
	}
	if sess.hasLogin() {
		client, err := e.Client()
		if err != nil {
			return nil, err
		}
		client = withScope(client, e.AllowedHosts)
		timeout, err := e.timeoutDuration()
		if err != nil {
			return nil, err
		}
		if err := sess.Bootstrap(ctx, client, timeout); err != nil {
			return nil, err
		}
		if err := e.SaveSession(sess); err != nil {
			return nil, fmt.Errorf("save session cache: %w", err)
		}
		// Login is now cached; keep the recipe for 401 re-login during replay.
	} else {
		sess.Prepared = true
	}
	return sess, nil
}

// Up makes sure the target is running and healthy, prepares auth, and runs
// the snapshot hook if it had to provision the target from cold.
func (e *Environment) Up(ctx context.Context) (*UpResult, error) {
	st := e.readState()
	if e.isHealthy(ctx) {
		sess, err := e.PrepareSession(ctx)
		if err != nil {
			return nil, err
		}
		if st.Status != "up" {
			now := time.Now().UTC().Format(time.RFC3339)
			if err := e.writeState(EnvState{Status: "up", StartedAt: now}); err != nil {
				return nil, err
			}
		}
		return &UpResult{AlreadyUp: true, PID: st.PID, Session: sess}, nil
	}

	// Cold provisioning: stale cookies belong to the old target instance.
	_ = e.clearSessionCache()
	provisioned := e.Hooks.Setup != nil || e.Hooks.Start != nil
	pid := 0
	started := false
	cleanup := func() {
		if started && pid > 0 {
			terminateProcessGroup(pid)
		}
		if provisioned && e.Hooks.Teardown != nil {
			_ = e.Hooks.Teardown.run(context.Background(), e.Dir, e.Name, e.BaseURL)
		}
		_ = e.clearSessionCache()
		_ = e.writeState(EnvState{Status: "down"})
	}
	if e.Hooks.Setup != nil {
		if err := e.Hooks.Setup.run(ctx, e.Dir, e.Name, e.BaseURL); err != nil {
			cleanup()
			return nil, fmt.Errorf("setup hook: %w", err)
		}
	}
	if e.Hooks.Start != nil {
		p, err := e.Hooks.Start.start(e.Dir, e.Name, e.BaseURL, filepath.Join(e.Dir, "target.log"))
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("start hook: %w", err)
		}
		pid = p
		started = true
	}
	if err := e.waitHealthy(ctx); err != nil {
		tail := ""
		if started {
			tail = tailFile(filepath.Join(e.Dir, "target.log"), 1200)
		}
		cleanup()
		if tail != "" {
			return nil, fmt.Errorf("start target: %w (log tail: %s)", err, tail)
		}
		return nil, fmt.Errorf("start target: %w", err)
	}
	sess, err := e.prepareSession(ctx, false)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("prepare session: %w", err)
	}
	if e.Hooks.Snapshot != nil {
		if err := e.Hooks.Snapshot.run(ctx, e.Dir, e.Name, e.BaseURL); err != nil {
			cleanup()
			return nil, fmt.Errorf("snapshot hook: %w", err)
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if err := e.writeState(EnvState{Status: "up", PID: pid, PIDFingerprint: processFingerprint(pid), StartedAt: now}); err != nil {
		cleanup()
		return nil, err
	}
	return &UpResult{StartedByUs: provisioned, PID: pid, Session: sess}, nil
}

// Down stops the environment's started target (by recorded PID/process group),
// runs the teardown hook, clears cached auth, and marks the environment down.
func (e *Environment) Down(ctx context.Context) error {
	st := e.readState()
	if st.PID > 0 && (st.PIDFingerprint == "" || processFingerprint(st.PID) == st.PIDFingerprint) {
		terminateProcessGroup(st.PID)
	}
	var firstErr error
	if e.Hooks.Teardown != nil {
		if err := e.Hooks.Teardown.run(ctx, e.Dir, e.Name, e.BaseURL); err != nil {
			firstErr = fmt.Errorf("teardown hook: %w", err)
		}
	}
	_ = e.clearSessionCache()
	if err := e.writeState(EnvState{Status: "down"}); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// ConfigFor builds pipeline config bound to this environment: base URL, scope,
// session, recipes in the env dir, and the restore hook before each chain.
func (e *Environment) ConfigFor(session *Session) (Config, error) {
	client, err := e.Client()
	if err != nil {
		return Config{}, err
	}
	timeout, err := e.timeoutDuration()
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		RecipeDir:       e.Dir,
		Workers:         e.Workers,
		Timeout:         timeout,
		Client:          client,
		Session:         session,
		BaseURL:         e.BaseURL,
		AllowedHosts:    append([]string(nil), e.AllowedHosts...),
		CallbackListen:  e.CallbackListen,
		CallbackBaseURL: e.CallbackBaseURL,
		StateRunner:     shellStateRunner(e.Dir, hookVars(e.Dir, e.Name, e.BaseURL)),
		Secrets:         append([]string(nil), e.SecretValues...),
	}
	if e.Hooks.Restore != nil {
		cfg.BeforeChain = func(ctx context.Context) error {
			return e.Hooks.Restore.run(ctx, e.Dir, e.Name, e.BaseURL)
		}
		if cfg.Workers == 0 {
			// Shared target state: serialize proofs unless the user opted into workers.
			cfg.Workers = 1
		}
	}
	return cfg, nil
}

// Status reports lifecycle, health, cache, recipe, and run counts.
func (e *Environment) Status(ctx context.Context) (*EnvStatus, error) {
	st := e.readState()
	healthy := e.isHealthy(ctx)
	status := st.Status
	if status == "" {
		if healthy {
			status = "up"
		} else {
			status = "down"
		}
	}
	out := &EnvStatus{
		Name:    e.Name,
		Dir:     e.Dir,
		BaseURL: e.BaseURL,
		Status:  status,
		Healthy: healthy,
		PID:     st.PID,
	}
	if cached := e.loadFreshSession(); cached != nil {
		out.SessionCached = true
		out.SessionUpdatedAt = cached.UpdatedAt
	}
	if data, err := os.ReadFile(filepath.Join(e.Dir, "recipes.json")); err == nil {
		var recipes []Recipe
		if json.Unmarshal(data, &recipes) == nil {
			out.Recipes = len(recipes)
		}
	}
	if entries, err := os.ReadDir(filepath.Join(e.Dir, "runs")); err == nil {
		for _, ent := range entries {
			if ent.IsDir() {
				out.Runs++
			}
		}
	}
	return out, nil
}
