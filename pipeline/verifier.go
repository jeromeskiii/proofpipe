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
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxResponseBytes = 2 << 20 // 2 MiB

// Pipeline runs web proofs with a bounded worker pool.
type Pipeline struct {
	cfg         Config
	contracts   map[string]Contract
	contractsMu sync.RWMutex
	registerErr error
}

// New builds a pipeline with defaults applied.
func New(cfg Config) *Pipeline {
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	p := &Pipeline{cfg: cfg, contracts: WebContracts()}
	for _, c := range cfg.Contracts {
		if err := p.Register(c); err != nil {
			p.registerErr = err
			break
		}
	}
	return p
}

// Register adds or overrides a proof contract by class name.
func (p *Pipeline) Register(c Contract) error {
	if c == nil {
		return fmt.Errorf("contract is nil")
	}
	class := strings.ToLower(strings.TrimSpace(c.Class()))
	if class == "" {
		return fmt.Errorf("contract class is empty")
	}
	p.contractsMu.Lock()
	defer p.contractsMu.Unlock()
	if p.contracts == nil {
		p.contracts = map[string]Contract{}
	}
	p.contracts[class] = c
	return nil
}

func (p *Pipeline) contractFor(class string) (Contract, bool) {
	p.contractsMu.RLock()
	defer p.contractsMu.RUnlock()
	c, ok := p.contracts[class]
	return c, ok
}

// Run verifies candidates, dedupes them, and writes findings, metrics, and
// recipes into the run directory.
func (p *Pipeline) Run(ctx context.Context, candidates []Candidate) (*RunResult, error) {
	return p.run(ctx, candidates, true)
}

func (p *Pipeline) run(ctx context.Context, candidates []Candidate, persistRecipes bool) (*RunResult, error) {
	if p.registerErr != nil {
		return nil, p.registerErr
	}
	started := time.Now().UTC()
	runID := strings.TrimSpace(p.cfg.RunID)
	if runID == "" {
		runID = NewRunID()
	}
	outDir := p.cfg.OutDir
	if outDir == "" {
		outDir = filepath.Join("runs", runID)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create run dir: %w", err)
	}

	if err := p.bootstrapSessions(ctx); err != nil {
		return nil, err
	}

	cb, err := NewCallbackServerAt(p.cfg.CallbackListen)
	if err != nil {
		return nil, fmt.Errorf("start callback server: %w", err)
	}
	defer cb.Close()
	callbackBase := cb.BaseURL()
	if p.cfg.CallbackBaseURL != "" {
		callbackBase = strings.TrimRight(p.cfg.CallbackBaseURL, "/")
	}

	// Normalize and dedupe: same class, sink, and parameter collapse to one proof.
	seen := make(map[string]bool)
	seenIDs := make(map[string]bool)
	unique := make([]Candidate, 0, len(candidates))
	deduped := 0
	for i, c := range candidates {
		c.Class = strings.ToLower(strings.TrimSpace(c.Class))
		normalizeRequest := func(req Request) Request {
			req.Method = strings.ToUpper(strings.TrimSpace(req.Method))
			if req.Method == "" {
				req.Method = http.MethodGet
			}
			if p.cfg.BaseURL != "" && strings.HasPrefix(req.URL, "/") {
				req.URL = strings.TrimRight(p.cfg.BaseURL, "/") + req.URL
			}
			return req
		}
		if len(c.Chain) == 0 && strings.TrimSpace(c.Request.URL) != "" {
			c.Chain = []Step{{Name: "request", Session: c.Session, Request: c.Request}}
		}
		// Clone before normalizing so caller-owned slices are never mutated.
		if len(c.Chain) > 0 {
			c.Chain = cloneSteps(c.Chain)
		}
		for j := range c.Chain {
			if c.Chain[j].Session == "" {
				c.Chain[j].Session = c.Session
			}
			c.Chain[j].Request = normalizeRequest(c.Chain[j].Request)
		}
		if c.Request.URL != "" {
			c.Request = normalizeRequest(c.Request)
		}
		if c.ID == "" {
			c.ID = fmt.Sprintf("cand-%03d", i+1)
		}
		key := dedupeKey(c)
		if seen[key] {
			deduped++
			continue
		}
		seen[key] = true
		unique = append(unique, c)
	}

	findings := make([]Finding, len(unique))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < p.cfg.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				c := unique[idx]
				f := p.verifyCandidate(ctx, c, cb, callbackBase)
				findings[idx] = f
			}
		}()
	}
	for idx := range unique {
		jobs <- idx
	}
	close(jobs)
	wg.Wait()

	// Assign stable unique finding IDs.
	for i := range findings {
		base := findings[i].ID
		if base == "" {
			base = fmt.Sprintf("finding-%03d", i+1)
		}
		id := base
		for n := 2; seenIDs[id]; n++ {
			id = fmt.Sprintf("%s-%d", base, n)
		}
		seenIDs[id] = true
		findings[i].ID = id
	}

	if !p.cfg.NoRedact {
		for i := range findings {
			// Planning can fail before evidence exists. Discover literal URL
			// credentials from the captured inputs before sanitizing outputs.
			requests := []Request{unique[i].Request}
			for _, step := range unique[i].Chain {
				requests = append(requests, step.Request)
			}
			redactFinding(&findings[i], p.cfg.Secrets, requests...)
		}
	}
	finished := time.Now().UTC()
	metrics := buildMetrics(runID, started, finished, candidates, unique, deduped, findings)
	var recipes []Recipe
	if persistRecipes {
		var err error
		recipes, err = p.updateRecipes(outDir, findings, unique, finished)
		if err != nil {
			return nil, fmt.Errorf("update recipes: %w", err)
		}
	}

	store := &Store{Dir: outDir}
	if err := store.WriteJSON("findings.json", findings); err != nil {
		return nil, err
	}
	if err := store.WriteJSON("metrics.json", metrics); err != nil {
		return nil, err
	}
	if err := store.WriteJSON("findings.sarif", BuildSARIF(findings)); err != nil {
		return nil, err
	}

	return &RunResult{
		RunID:    runID,
		OutDir:   outDir,
		Findings: findings,
		Metrics:  metrics,
		Recipes:  recipes,
	}, nil
}

func dedupeKey(c Candidate) string {
	steps := effectiveSteps(c)
	idx, err := targetStepIndex(c, steps)
	if err != nil || idx < 0 || idx >= len(steps) {
		idx = len(steps) - 1
	}
	req := steps[idx].Request
	u, err := url.Parse(req.URL)
	if err != nil {
		return c.Class + "|" + req.Method + "|" + req.URL + "|" + c.Point
	}
	// Ignore query string: the injection point already identifies the parameter.
	class := c.Class
	if strings.EqualFold(class, "sqli") {
		// Different SQLi proof techniques on the same sink are distinct proofs.
		class += "|" + sqliTechnique(c)
	}
	return strings.ToLower(class + "|" + req.Method + "|" + u.Scheme + "://" + u.Host + u.Path + "|" + c.Point)
}

func (p *Pipeline) verifyCandidate(ctx context.Context, c Candidate, cb *CallbackServer, callbackBase string) Finding {
	start := time.Now()
	f := Finding{
		ID:          c.ID,
		CandidateID: c.ID,
		Class:       c.Class,
		Title:       c.Title,
		Severity:    c.Severity,
		Stack:       c.Stack,
		Point:       c.Point,
	}
	contract, ok := p.contractFor(c.Class)
	if !ok {
		f.Tier = TierCandidate
		f.Reason = fmt.Sprintf("unsupported class %q", c.Class)
		f.DurationMS = time.Since(start).Milliseconds()
		return f
	}
	// Plan each attempt with its own callback token so delayed callbacks can
	// never contaminate a later attempt.
	baseToken := NewCallbackToken()
	planFor := func(suffix string) (ProofPlan, error) {
		return contract.Plan(c, PlanContext{CallbackBase: callbackBase, Token: baseToken + "-" + suffix})
	}
	plan1, err := planFor("p1")
	if err != nil {
		f.Tier = TierCandidate
		f.Reason = "plan: " + err.Error()
		f.DurationMS = time.Since(start).Milliseconds()
		return f
	}
	plan2, err := planFor("p2")
	if err != nil {
		f.Tier = TierCandidate
		f.Reason = "plan: " + err.Error()
		f.DurationMS = time.Since(start).Milliseconds()
		return f
	}
	planNeg, err := planFor("n1")
	if err != nil {
		f.Tier = TierCandidate
		f.Reason = "plan: " + err.Error()
		f.DurationMS = time.Since(start).Milliseconds()
		return f
	}
	f.Payload = plan1.Payload
	f.Steps = len(plan1.Positive.Steps)
	f.PositiveChecks = plan1.PositiveChecks
	f.NegativeChecks = planNeg.NegativeChecks

	// Run the positive proof chain twice to catch flake.
	pos1, ok1, detail1 := p.runChainAndCheck(ctx, plan1.Positive, "pos_1", plan1.PositiveChecks, cb)
	pos2, ok2, detail2 := p.runChainAndCheck(ctx, plan2.Positive, "pos_2", plan2.PositiveChecks, cb)
	f.Evidence = append(f.Evidence, pos1.Evidence...)
	f.Evidence = append(f.Evidence, pos2.Evidence...)

	switch {
	case ok1 && ok2:
		// Only pay for the negative control once the positive proof repeats.
		neg, clean, negDetail := p.runChainAndCheck(ctx, planNeg.Negative, "neg_1", planNeg.NegativeChecks, cb)
		f.Evidence = append(f.Evidence, neg.Evidence...)
		if clean {
			f.Tier = TierVerified
			f.Reason = "positive proven 2/2; negative control clean"
		} else {
			f.Tier = TierReproduced
			f.Reason = "positive proven 2/2; negative control also showed the effect: " + negDetail
		}
	case ok1 != ok2:
		f.Tier = TierFlaky
		if ok1 {
			f.Reason = "positive proven 1/2; second run failed: " + detail2
		} else {
			f.Reason = "positive proven 1/2; first run failed: " + detail1
		}
	default:
		f.Tier = TierCandidate
		f.Reason = "positive not proven: " + detail1
	}
	f.DurationMS = time.Since(start).Milliseconds()
	return f
}

// chainExecution is the outcome of replaying one proof chain.
type chainExecution struct {
	Evidence     []Evidence
	Final        Response
	FailedStep   string
	Err          error
	StateOutputs map[string]StateResult
}

func (e *chainExecution) responseFor(step string) (Response, bool) {
	sel := strings.TrimSpace(step)
	if sel == "" || strings.EqualFold(sel, "final") {
		if len(e.Evidence) == 0 {
			return Response{}, false
		}
		return e.Final, true
	}
	for i := len(e.Evidence) - 1; i >= 0; i-- {
		if e.Evidence[i].Step == sel {
			return e.Evidence[i].Response, true
		}
	}
	if strings.HasPrefix(sel, "#") {
		if n, err := strconv.Atoi(strings.TrimPrefix(sel, "#")); err == nil && n >= 1 && n <= len(e.Evidence) {
			return e.Evidence[n-1].Response, true
		}
	}
	if strings.HasPrefix(sel, "step-") {
		if n, err := strconv.Atoi(strings.TrimPrefix(sel, "step-")); err == nil && n >= 1 && n <= len(e.Evidence) {
			return e.Evidence[n-1].Response, true
		}
	}
	return Response{}, false
}

// reconcileJarCookies removes static Cookie header entries that the chain's
// cookie jar already has for this URL. Go's client appends jar cookies to the
// header, so leaving the stale value would send the same cookie name twice.
func reconcileJarCookies(req Request, jar http.CookieJar) Request {
	if jar == nil {
		return req
	}
	u, err := url.Parse(req.URL)
	if err != nil {
		return req
	}
	jarCookies := jar.Cookies(u)
	if len(jarCookies) == 0 {
		return req
	}
	existing := headerValue(req.Headers, "Cookie")
	if existing == "" {
		return req
	}
	jarNames := make(map[string]bool, len(jarCookies))
	for _, ck := range jarCookies {
		jarNames[ck.Name] = true
	}
	out := cloneRequest(req)
	kept := make([]string, 0, 4)
	for _, piece := range strings.Split(existing, ";") {
		p := strings.TrimSpace(piece)
		if p == "" {
			continue
		}
		name, _, ok := strings.Cut(p, "=")
		if !ok {
			kept = append(kept, p)
			continue
		}
		if jarNames[strings.TrimSpace(name)] {
			continue
		}
		kept = append(kept, p)
	}
	if len(kept) == 0 {
		if k := headerKey(out.Headers, "Cookie"); k != "" {
			delete(out.Headers, k)
		}
		return out
	}
	setHeader(out.Headers, "Cookie", strings.Join(kept, "; "))
	return out
}

// resolveSessionURLs makes relative login endpoints usable against BaseURL.
func resolveSessionURLs(s *Session, baseURL string) {
	if s == nil || strings.TrimSpace(baseURL) == "" {
		return
	}
	base := strings.TrimRight(baseURL, "/")
	if s.Login != nil && strings.HasPrefix(s.Login.URL, "/") {
		s.Login.URL = base + s.Login.URL
	}
	for i := range s.LoginChain {
		if strings.HasPrefix(s.LoginChain[i].Request.URL, "/") {
			s.LoginChain[i].Request.URL = base + s.LoginChain[i].Request.URL
		}
	}
	for _, prof := range s.Sessions {
		resolveSessionURLs(prof, base)
	}
}

func (p *Pipeline) bootstrapSessions(ctx context.Context) error {
	if p.cfg.Session == nil {
		return nil
	}
	if err := p.bootstrapSessionTree(ctx, p.cfg.Session); err != nil {
		return fmt.Errorf("bootstrap session: %w", err)
	}
	return nil
}

func (p *Pipeline) bootstrapSessionTree(ctx context.Context, s *Session) error {
	resolveSessionURLs(s, p.cfg.BaseURL)
	if !s.isPrepared() {
		if err := s.Bootstrap(ctx, p.client(), p.cfg.Timeout); err != nil {
			return err
		}
	}
	names := make([]string, 0, len(s.Sessions))
	for name := range s.Sessions {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		prof := s.Sessions[name]
		if prof == nil {
			return fmt.Errorf("session profile %q is empty", name)
		}
		if err := p.bootstrapSessionTree(ctx, prof); err != nil {
			return fmt.Errorf("session profile %q: %w", name, err)
		}
	}
	return nil
}

func (p *Pipeline) sessionFor(name string) (*Session, error) {
	if name == "" {
		return p.cfg.Session, nil
	}
	if p.cfg.Session == nil || p.cfg.Session.Sessions == nil {
		return nil, fmt.Errorf("unknown session %q", name)
	}
	prof, ok := p.cfg.Session.Sessions[name]
	if !ok || prof == nil {
		return nil, fmt.Errorf("unknown session %q", name)
	}
	return prof, nil
}

func (p *Pipeline) executeChain(ctx context.Context, chain Chain, seq string) chainExecution {
	var exec chainExecution
	if len(chain.Steps) == 0 {
		exec.Err = fmt.Errorf("empty proof chain")
		return exec
	}
	baseClient := *p.client()
	jars := map[string]http.CookieJar{}
	getJar := func(name string) (http.CookieJar, error) {
		if j, ok := jars[name]; ok {
			return j, nil
		}
		j, err := cookiejar.New(nil)
		if err != nil {
			return nil, err
		}
		jars[name] = j
		return j, nil
	}
	seedJar := func(jar http.CookieJar, rawURL string, cookies map[string]string) {
		if len(cookies) == 0 {
			return
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			return
		}
		list := make([]*http.Cookie, 0, len(cookies))
		names := make([]string, 0, len(cookies))
		for name := range cookies {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			list = append(list, &http.Cookie{Name: name, Value: cookies[name], Path: "/"})
		}
		jar.SetCookies(u, list)
	}
	vars := map[string]string{}
	for i, step := range chain.Steps {
		name := stepName(step, i)
		sess, err := p.sessionFor(step.Session)
		if err != nil {
			exec.FailedStep = name
			exec.Err = fmt.Errorf("step %d (%s): %v", i+1, name, err)
			return exec
		}
		jar, err := getJar(step.Session)
		if err != nil {
			exec.Err = err
			return exec
		}
		rawReq, err := substituteRequest(step.Request, vars)
		if err != nil {
			exec.FailedStep = name
			exec.Err = fmt.Errorf("step %d (%s): %v", i+1, name, err)
			return exec
		}
		req := rawReq
		if sess != nil {
			req = sess.Apply(req)
		}
		req = reconcileJarCookies(req, jar)
		client := baseClient
		client.Jar = jar
		var gen uint64
		if sess != nil {
			gen = sess.authGeneration()
		}
		ev := Evidence{Sequence: seq, Step: name, Request: req}
		resp, rerr := p.replayWithClient(ctx, &client, req)
		if rerr == nil && resp.Status == http.StatusUnauthorized && sess != nil && sess.hasLogin() {
			if aerr := sess.refreshAfter(ctx, p.client(), p.cfg.Timeout, gen); aerr != nil {
				ev.Response = resp
				exec.Evidence = append(exec.Evidence, ev)
				exec.Final = resp
				exec.FailedStep = name
				exec.Err = fmt.Errorf("step %d (%s): relogin: %v", i+1, name, aerr)
				return exec
			}
			// Replace the chain jar for this session so fresh credentials win
			// over any stale captured or previous-response cookies.
			if freshJar, jerr := cookiejar.New(nil); jerr == nil {
				seedJar(freshJar, req.URL, sess.snapshotCookies())
				jars[step.Session] = freshJar
				jar = freshJar
				req = sess.Apply(rawReq)
				req = reconcileJarCookies(req, jar)
				client = baseClient
				client.Jar = jar
				ev.Request = req
				resp, rerr = p.replayWithClient(ctx, &client, req)
			}
		}
		ev.Response = resp
		exec.Evidence = append(exec.Evidence, ev)
		exec.Final = resp
		if rerr != nil {
			exec.FailedStep = name
			exec.Err = fmt.Errorf("step %d (%s): request error: %v", i+1, name, rerr)
			return exec
		}
		for _, ex := range step.Extract {
			val, xerr := extractValue(ex, resp, jar, req.URL)
			if xerr != nil {
				if ex.Optional {
					continue
				}
				exec.FailedStep = name
				exec.Err = fmt.Errorf("step %d (%s): extract %q: %v", i+1, name, ex.Name, xerr)
				return exec
			}
			vars[ex.Name] = val
		}
	}
	return exec
}

func (p *Pipeline) runChainAndCheck(ctx context.Context, chain Chain, seq string, checks []Check, cb *CallbackServer) (chainExecution, bool, string) {
	if p.cfg.BeforeChain != nil {
		if err := p.cfg.BeforeChain(ctx); err != nil {
			exec := chainExecution{Err: fmt.Errorf("before chain: %w", err)}
			return exec, false, exec.Err.Error()
		}
	}
	cbMark := cb.Mark()
	exec := p.executeChain(ctx, chain, seq)
	if exec.Err != nil {
		return exec, false, exec.Err.Error()
	}
	exec.StateOutputs = make(map[string]StateResult)
	for _, ch := range checks {
		if ch.Kind != CheckStateContains && ch.Kind != CheckStateNotContains {
			continue
		}
		if _, done := exec.StateOutputs[ch.Command]; done {
			continue
		}
		exec.StateOutputs[ch.Command] = runStateCommand(ctx, p.cfg.StateRunner, ch.Command)
	}
	ok, detail := EvalChecks(checks, &exec, cb, cbMark)
	return exec, ok, detail
}

type scopeTransport struct {
	base    http.RoundTripper
	allowed []string
}

func (t *scopeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || !hostAllowed(req.URL.Host, req.URL.Hostname(), t.allowed) {
		return nil, fmt.Errorf("out of scope: %s", req.URL)
	}
	return t.base.RoundTrip(req)
}

// withScope wraps a client's transport so the initial request, redirects, and
// login calls are all checked against the allowlist.
func withScope(client *http.Client, allowed []string) *http.Client {
	if client == nil {
		client = &http.Client{}
	}
	if len(allowed) == 0 {
		return client
	}
	c := *client
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	c.Transport = &scopeTransport{base: base, allowed: append([]string(nil), allowed...)}
	return &c
}

func (p *Pipeline) client() *http.Client {
	base := p.cfg.Client
	if base == nil {
		base = &http.Client{}
	}
	return withScope(base, p.cfg.AllowedHosts)
}

func (p *Pipeline) replay(ctx context.Context, req Request) (Response, error) {
	return p.replayWithClient(ctx, p.client(), req)
}

func (p *Pipeline) replayWithClient(ctx context.Context, client *http.Client, req Request) (Response, error) {
	if len(p.cfg.AllowedHosts) > 0 {
		u, err := url.Parse(req.URL)
		if err != nil || !hostAllowed(u.Host, u.Hostname(), p.cfg.AllowedHosts) {
			msg := "out of scope: " + req.URL
			return Response{Status: 0, Body: msg}, fmt.Errorf("%s", msg)
		}
	}
	rctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()

	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if req.Body != "" {
		body = strings.NewReader(req.Body)
	}
	hreq, err := http.NewRequestWithContext(rctx, method, req.URL, body)
	if err != nil {
		return Response{Status: 0, Body: "request build error: " + err.Error()}, err
	}
	for k, v := range req.Headers {
		if strings.EqualFold(k, "Host") {
			hreq.Host = v
			continue
		}
		hreq.Header.Set(k, v)
	}
	if hreq.Header.Get("User-Agent") == "" {
		hreq.Header.Set("User-Agent", "proofpipe/0.1")
	}

	start := time.Now()
	resp, err := client.Do(hreq)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return Response{Status: 0, Body: "request error: " + err.Error(), DurationMS: dur}, err
	}
	defer resp.Body.Close()
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if rerr != nil {
		return Response{Status: resp.StatusCode, Headers: flattenHeaders(resp.Header), Body: string(data), DurationMS: dur}, rerr
	}
	return Response{
		Status:     resp.StatusCode,
		Headers:    flattenHeaders(resp.Header),
		Body:       string(data),
		DurationMS: dur,
	}, nil
}

func hostAllowed(hostport, hostname string, allowed []string) bool {
	hostport = strings.ToLower(strings.TrimSpace(hostport))
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	for _, raw := range allowed {
		a := strings.ToLower(strings.TrimSpace(raw))
		if a == "" {
			continue
		}
		if a == hostport || a == hostname {
			return true
		}
		if strings.HasPrefix(a, "*.") {
			suffix := a[1:] // ".example.com"
			if strings.HasSuffix(hostname, suffix) {
				return true
			}
		}
	}
	return false
}

func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		out[k] = strings.Join(vals, ", ")
	}
	return out
}

func buildMetrics(runID string, started, finished time.Time, all, unique []Candidate, deduped int, findings []Finding) Metrics {
	m := Metrics{
		RunID:      runID,
		StartedAt:  started.Format(time.RFC3339),
		DurationMS: finished.Sub(started).Milliseconds(),
		Candidates: len(all),
		Deduped:    deduped,
		Unique:     len(unique),
		ByClass:    make(map[string]ClassMetrics),
	}
	var totalFindingMS int64
	for _, f := range findings {
		totalFindingMS += f.DurationMS
		cm := m.ByClass[f.Class]
		cm.Candidates++
		switch f.Tier {
		case TierVerified:
			m.Verified++
			cm.Verified++
		case TierReproduced:
			m.Reproduced++
			cm.Reproduced++
			m.ControlFailures++
		case TierFlaky:
			m.Flaky++
			cm.Flaky++
		default:
			m.Unverified++
			cm.Unverified++
		}
		m.ByClass[f.Class] = cm
	}
	if len(findings) > 0 {
		m.AvgFindingMS = totalFindingMS / int64(len(findings))
	}
	if len(findings) > 0 {
		m.VerificationRate = float64(m.Verified) / float64(len(findings))
	}
	hours := finished.Sub(started).Hours()
	if hours > 0 {
		m.ProofsPerHour = float64(m.Verified) / hours
	}
	return m
}

func (p *Pipeline) updateRecipes(outDir string, findings []Finding, candidates []Candidate, at time.Time) ([]Recipe, error) {
	dir := p.cfg.RecipeDir
	if dir == "" {
		dir = outDir
	}
	path := filepath.Join(dir, "recipes.json")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var recipes []Recipe
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &recipes)
	}
	idx := make(map[string]int, len(recipes))
	for i, r := range recipes {
		idx[recipeKey(r)] = i
	}
	for i, f := range findings {
		if f.Tier != TierVerified {
			continue
		}
		r := Recipe{
			ID:             f.CandidateID,
			Class:          f.Class,
			Stack:          f.Stack,
			Point:          f.Point,
			Payload:        recipePayload(f),
			Steps:          f.Steps,
			LastVerifiedAt: at.Format(time.RFC3339),
		}
		if i < len(candidates) {
			c := cloneCandidate(candidates[i])
			r.Candidate = &c
		}
		k := recipeKey(r)
		if _, ok := idx[k]; !ok {
			// Adopt a legacy entry (no stored candidate) with the same proof key.
			legacy := recipeKey(Recipe{Class: r.Class, Stack: r.Stack, Point: r.Point, Payload: r.Payload, Steps: r.Steps})
			if j, ok := idx[legacy]; ok && recipes[j].Candidate == nil {
				k = legacy
			}
		}
		if j, ok := idx[k]; ok {
			recipes[j].VerifiedCount++
			recipes[j].LastVerifiedAt = r.LastVerifiedAt
			recipes[j].ID = r.ID
			recipes[j].Candidate = r.Candidate
		} else {
			r.VerifiedCount = 1
			recipes = append(recipes, r)
			idx[k] = len(recipes) - 1
		}
	}
	sort.SliceStable(recipes, func(i, j int) bool {
		return recipeKey(recipes[i]) < recipeKey(recipes[j])
	})
	if err := (&Store{Dir: dir}).WriteJSON("recipes.json", recipes); err != nil {
		return nil, err
	}
	// Recipes embed the original candidate request (which may carry auth
	// headers), so keep the file owner-only.
	_ = os.Chmod(path, 0o600)
	return recipes, nil
}

func cloneCandidate(c Candidate) Candidate {
	out := c
	out.Hint = nil
	if len(c.Hint) > 0 {
		out.Hint = make(map[string]string, len(c.Hint))
		for k, v := range c.Hint {
			out.Hint[k] = v
		}
	}
	out.Request = cloneRequest(c.Request)
	if len(c.Chain) > 0 {
		out.Chain = cloneSteps(c.Chain)
	}
	return out
}

func recipePayload(f Finding) string {
	if f.Class == "ssrf" {
		// Callback URLs include a fresh port and token every run, so keep the
		// recipe key stable instead of adding a new entry for each run.
		return "$CALLBACK"
	}
	return f.Payload
}

func recipeKey(r Recipe) string {
	target := ""
	if r.Candidate != nil {
		steps := effectiveSteps(*r.Candidate)
		idx, err := targetStepIndex(*r.Candidate, steps)
		if err != nil || idx < 0 || idx >= len(steps) {
			idx = len(steps) - 1
		}
		if idx >= 0 && idx < len(steps) {
			target = steps[idx].Request.Method + " " + steps[idx].Request.URL
		}
	}
	return fmt.Sprintf("%s|%s|%s|%s|%d|%s|%s", r.Class, r.Stack, r.Point, r.Payload, r.Steps, r.ID, target)
}

// Store writes JSON artifacts into a run directory.
type Store struct {
	Dir string
}

// WriteJSON writes v as indented JSON to Dir/name.
func (s *Store) WriteJSON(name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", name, err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(s.Dir, name), data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}
