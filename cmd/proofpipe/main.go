// Command proofpipe is the CLI for the web proof pipeline.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"proofpipe/pipeline"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "demo":
		err = runDemo(os.Args[2:])
	case "verify":
		err = runVerify(os.Args[2:])
	case "import":
		err = runImport(os.Args[2:])
	case "env":
		err = runEnv(os.Args[2:])
	case "metrics":
		err = runMetrics(os.Args[2:])
	case "help", "-h", "--help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(exitCode(err))
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `proofpipe - web proof pipeline (candidate -> validated proof)

Usage:
  proofpipe demo   [--out runs/demo] [--workers 4] [--app demo/vulnapp.py]
  proofpipe import --har traffic.har --class sqli --point query:q [--url-substr /search]
  proofpipe import --har flow.har --chain --extract '#1:token=...' --class idor --point query:id
  proofpipe import --raw request.txt --base-url https://target.test --class xss --point query:q
  proofpipe verify --input candidates.json [--env environments/demo] [--session session.json] [--fail-on-unverified]
  proofpipe env up|down|status <envdir>
  proofpipe metrics --run runs/demo

Exit codes:
  0  success (or all findings verified when --fail-on-unverified is set)
  1  runtime/config error
  2  usage error
  3  --fail-on-unverified and at least one finding is not verified

Commands:
  demo     start the local vulnerable app and run the demo proof suite
  import   turn captured HAR traffic or a raw HTTP request into candidates
  env      manage a reusable per-target environment (lifecycle, session cache, recipes)
  verify   verify candidates against live targets (optionally via --env)
  metrics  print the funnel for a finished run directory
`)
}

func runDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	out := fs.String("out", "runs/demo", "run output directory")
	workers := fs.Int("workers", 4, "parallel verifier workers")
	timeout := fs.Duration("timeout", 10*time.Second, "per-request timeout")
	app := fs.String("app", "demo/vulnapp.py", "path to the demo vulnerable app")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*app); err != nil {
		return fmt.Errorf("demo app not found at %q: %w", *app, err)
	}
	target, err := pipeline.StartDemoTarget(*app)
	if err != nil {
		return err
	}
	defer target.Stop()
	fmt.Printf("demo target: %s\n", target.BaseURL)

	res, err := pipeline.New(pipeline.Config{
		OutDir:  *out,
		Workers: *workers,
		Timeout: *timeout,
	}).Run(context.Background(), pipeline.DemoCandidates(target.BaseURL))
	if err != nil {
		return err
	}
	printResult(res)
	return nil
}

type verifyOpts struct {
	input            string
	out              string
	recipeDir        string
	sessionPath      string
	headers          []string
	workers          int
	timeout          time.Duration
	insecure         bool
	noRedact         bool
	failOnUnverified bool
	proxy            string
	allowed          []string
	callbackListen   string
	callbackURL      string
	envPath          string
}

type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

func exitCode(err error) int {
	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code
	}
	return 1
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	opts := verifyOpts{}
	fs.StringVar(&opts.input, "input", "", "candidates JSON file (array or {\"candidates\": [...]})")
	fs.StringVar(&opts.out, "out", "", "run output directory (default runs/verify, or <env>/runs/<run-id> with --env)")
	fs.IntVar(&opts.workers, "workers", 0, "parallel verifier workers (default 4, or env workers)")
	fs.DurationVar(&opts.timeout, "timeout", 0, "per-request timeout (default 10s, or env timeout)")
	fs.StringVar(&opts.recipeDir, "recipes", "", "recipe directory (defaults to the run directory or env dir)")
	fs.StringVar(&opts.sessionPath, "session", "", "session JSON file: headers, cookies, optional login request")
	var headerFlags stringList
	fs.Var(&headerFlags, "header", "extra default header 'Name: value' (repeatable)")
	fs.BoolVar(&opts.insecure, "insecure", false, "skip TLS verification (self-signed targets)")
	fs.BoolVar(&opts.noRedact, "no-redact", false, "do not redact sensitive headers/secrets in stored evidence")
	fs.BoolVar(&opts.failOnUnverified, "fail-on-unverified", false, "exit 3 if any finding is not verified")
	fs.StringVar(&opts.proxy, "proxy", "", "HTTP proxy URL for replays, e.g. http://127.0.0.1:8080")
	scope := fs.String("scope", "", "comma-separated allowed hosts, e.g. target.test,*.target.test")
	fs.StringVar(&opts.callbackListen, "callback-listen", "", "address for the local SSRF callback listener (default 127.0.0.1:0)")
	fs.StringVar(&opts.callbackURL, "callback-url", "", "public/tunnel URL forwarding to --callback-listen for remote targets")
	fs.StringVar(&opts.envPath, "env", "", "per-target environment directory or environment.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	opts.headers = headerFlags
	if opts.input == "" {
		return fmt.Errorf("--input is required")
	}
	data, err := os.ReadFile(opts.input)
	if err != nil {
		return err
	}
	candidates, err := parseCandidates(data)
	if err != nil {
		return err
	}
	for _, h := range strings.Split(*scope, ",") {
		if h = strings.TrimSpace(h); h != "" {
			opts.allowed = append(opts.allowed, h)
		}
	}
	if opts.envPath != "" {
		return verifyWithEnv(context.Background(), candidates, opts)
	}
	return verifyStandalone(context.Background(), candidates, opts)
}

func verifyStandalone(ctx context.Context, candidates []pipeline.Candidate, opts verifyOpts) error {
	session, err := buildSession(opts.sessionPath, opts.headers)
	if err != nil {
		return err
	}
	client, err := pipeline.NewHTTPClient(opts.insecure, opts.proxy)
	if err != nil {
		return err
	}
	workers := opts.workers
	if workers <= 0 {
		workers = 4
	}
	timeout := opts.timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	out := opts.out
	if out == "" {
		out = "runs/verify"
	}
	callbackListen := opts.callbackListen
	if callbackListen == "" {
		callbackListen = "127.0.0.1:0"
	}
	res, err := pipeline.New(pipeline.Config{
		OutDir:          out,
		RecipeDir:       opts.recipeDir,
		Workers:         workers,
		Timeout:         timeout,
		Client:          client,
		Session:         session,
		AllowedHosts:    opts.allowed,
		CallbackListen:  callbackListen,
		CallbackBaseURL: opts.callbackURL,
		NoRedact:        opts.noRedact,
	}).Run(ctx, candidates)
	if err != nil {
		return err
	}
	printResult(res)
	return verifyGate(res, opts.failOnUnverified)
}

func verifyWithEnv(ctx context.Context, candidates []pipeline.Candidate, opts verifyOpts) error {
	env, err := pipeline.LoadEnvironment(opts.envPath)
	if err != nil {
		return err
	}
	// Apply transport overrides before Up so health checks and login use them.
	if opts.insecure {
		env.Insecure = true
	}
	if opts.proxy != "" {
		env.Proxy = opts.proxy
	}
	if opts.timeout > 0 {
		env.Timeout = opts.timeout.String()
	}
	if len(opts.allowed) > 0 {
		env.AllowedHosts = append([]string(nil), opts.allowed...)
	}
	up, err := env.Up(ctx)
	if err != nil {
		return err
	}
	if up.StartedByUs {
		defer func() {
			if derr := env.Down(context.Background()); derr != nil {
				fmt.Fprintln(os.Stderr, "warning: env down:", derr)
			}
		}()
	}
	session := up.Session
	cliSession, err := buildSession(opts.sessionPath, opts.headers)
	if err != nil {
		return err
	}
	if cliSession != nil {
		session = pipeline.MergeSessions(session, cliSession)
	}
	cfg, err := env.ConfigFor(session)
	if err != nil {
		return err
	}
	if opts.workers > 0 {
		cfg.Workers = opts.workers
	}
	if opts.timeout > 0 {
		cfg.Timeout = opts.timeout
	}
	if opts.recipeDir != "" {
		cfg.RecipeDir = opts.recipeDir
	}
	if opts.insecure || opts.proxy != "" {
		proxy := opts.proxy
		if proxy == "" {
			proxy = env.Proxy
		}
		client, err := pipeline.NewHTTPClient(opts.insecure || env.Insecure, proxy)
		if err != nil {
			return err
		}
		cfg.Client = client
	}
	if len(opts.allowed) > 0 {
		cfg.AllowedHosts = opts.allowed
	}
	if opts.callbackListen != "" {
		cfg.CallbackListen = opts.callbackListen
	}
	if opts.callbackURL != "" {
		cfg.CallbackBaseURL = opts.callbackURL
	}
	if opts.out != "" {
		cfg.OutDir = opts.out
	} else {
		cfg.RunID = pipeline.NewRunID()
		cfg.OutDir = filepath.Join(env.Dir, "runs", cfg.RunID)
	}
	if opts.noRedact {
		cfg.NoRedact = true
	}
	res, err := pipeline.New(cfg).Run(ctx, candidates)
	if err != nil {
		return err
	}
	printResult(res)
	return verifyGate(res, opts.failOnUnverified)
}

func verifyGate(res *pipeline.RunResult, fail bool) error {
	if !fail || res == nil {
		return nil
	}
	unverified := 0
	for _, f := range res.Findings {
		if f.Tier != pipeline.TierVerified {
			unverified++
		}
	}
	if unverified == 0 {
		return nil
	}
	return &exitError{code: 3, msg: fmt.Sprintf("%d finding(s) not verified", unverified)}
}

func runEnv(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: proofpipe env <up|down|status> <envdir>")
	}
	action, path := args[0], args[1]
	env, err := pipeline.LoadEnvironment(path)
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch action {
	case "up":
		if _, err := env.Up(ctx); err != nil {
			return err
		}
	case "down":
		if err := env.Down(ctx); err != nil {
			return err
		}
	case "status":
	default:
		return fmt.Errorf("unknown env action %q (want up, down, status)", action)
	}
	st, err := env.Status(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("env: %s\n", st.Name)
	fmt.Printf("dir: %s\n", st.Dir)
	fmt.Printf("base_url: %s\n", st.BaseURL)
	fmt.Printf("status: %s healthy=%t", st.Status, st.Healthy)
	if st.PID > 0 {
		fmt.Printf(" pid=%d", st.PID)
	}
	fmt.Println()
	if st.SessionCached {
		fmt.Printf("session_cache: valid (updated %s)\n", st.SessionUpdatedAt)
	} else {
		fmt.Println("session_cache: none/stale")
	}
	fmt.Printf("recipes: %d runs: %d\n", st.Recipes, st.Runs)
	return nil
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func buildSession(path string, headers []string) (*pipeline.Session, error) {
	if path == "" && len(headers) == 0 {
		return nil, nil
	}
	var s *pipeline.Session
	if path != "" {
		loaded, err := pipeline.LoadSession(path)
		if err != nil {
			return nil, err
		}
		s = loaded
	} else {
		s = &pipeline.Session{}
	}
	if s.Headers == nil {
		s.Headers = map[string]string{}
	}
	for _, h := range headers {
		name, value, ok := strings.Cut(h, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("bad --header %q, want 'Name: value'", h)
		}
		s.Headers[strings.TrimSpace(name)] = strings.TrimSpace(value)
	}
	return s, nil
}

func parseCandidates(data []byte) ([]pipeline.Candidate, error) {
	var list []pipeline.Candidate
	if err := json.Unmarshal(data, &list); err == nil {
		return list, nil
	}
	var wrapped struct {
		Candidates []pipeline.Candidate `json:"candidates"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return nil, fmt.Errorf("parse candidates: %w", err)
	}
	return wrapped.Candidates, nil
}

func runImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	harPath := fs.String("har", "", "HAR file (browser devtools or proxy export)")
	rawPath := fs.String("raw", "", "raw HTTP request file (Burp 'Copy request' / netcat capture)")
	baseURL := fs.String("base-url", "", "base URL for relative request targets in --raw")
	class := fs.String("class", "", "vulnerability class: sqli, xss, stored_xss, ssrf, idor, auth_bypass, rce, ssti, xxe, nosqli, authz")
	point := fs.String("point", "", "injection point, e.g. query:q or header:X-Forwarded-For")
	urlSubstr := fs.String("url-substr", "", "only import HAR entries whose URL contains this")
	id := fs.String("id", "", "candidate ID (default derived from request)")
	title := fs.String("title", "", "candidate title")
	severity := fs.String("severity", "", "candidate severity")
	stack := fs.String("stack", "", "tech stack label for recipes")
	payload := fs.String("payload", "", "hint.payload: PoC payload override")
	marker := fs.String("marker", "", "hint.marker: expected proof marker (idor/auth_bypass/rce)")
	otherID := fs.String("other-id", "", "hint.other_id: cross-object id for idor")
	negative := fs.String("negative", "", "hint.negative: explicit negative control value")
	technique := fs.String("technique", "", "sqli technique: error (default), boolean, or time")
	dialect := fs.String("dialect", "", "sqli time-based dialect: sqlite, mysql, postgres, mssql, oracle")
	delayMS := fs.String("delay-ms", "", "sqli time-based sleep milliseconds (default 1000)")
	truePayload := fs.String("true-payload", "", "sqli boolean hint.true_payload override")
	falsePayload := fs.String("false-payload", "", "sqli boolean hint.false_payload override")
	chain := fs.Bool("chain", false, "combine matched HAR entries or raw request blocks into one multi-request chain")
	targetStep := fs.String("target-step", "", "chain step to mutate: step name, #N, or empty for last")
	var extractFlags stringList
	fs.Var(&extractFlags, "extract", "chain extraction 'STEP:NAME=REGEX', e.g. '#1:token=name=\"csrf\" value=\"([^\"]+)\"'")
	out := fs.String("out", "-", "output candidates JSON file, - for stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*harPath == "") == (*rawPath == "") {
		return fmt.Errorf("provide exactly one of --har or --raw")
	}
	if *class == "" || *point == "" {
		return fmt.Errorf("--class and --point are required")
	}
	opts := pipeline.ImportOptions{
		Class:        *class,
		Point:        *point,
		Severity:     *severity,
		Stack:        *stack,
		ID:           *id,
		Title:        *title,
		URLSubstr:    *urlSubstr,
		Payload:      *payload,
		Marker:       *marker,
		OtherID:      *otherID,
		Negative:     *negative,
		Technique:    *technique,
		Dialect:      *dialect,
		DelayMS:      *delayMS,
		TruePayload:  *truePayload,
		FalsePayload: *falsePayload,
		Chain:        *chain,
		TargetStep:   *targetStep,
		Extracts:     extractFlags,
	}
	var candidates []pipeline.Candidate
	var err error
	if *harPath != "" {
		data, rerr := os.ReadFile(*harPath)
		if rerr != nil {
			return rerr
		}
		candidates, err = pipeline.CandidatesFromHAR(data, opts)
	} else {
		data, rerr := os.ReadFile(*rawPath)
		if rerr != nil {
			return rerr
		}
		var c pipeline.Candidate
		c, err = pipeline.CandidateFromRaw(data, *baseURL, opts)
		candidates = []pipeline.Candidate{c}
	}
	if err != nil {
		return err
	}
	wrapped := struct {
		Candidates []pipeline.Candidate `json:"candidates"`
	}{Candidates: candidates}
	data, err := json.MarshalIndent(wrapped, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if *out == "-" {
		_, err = os.Stdout.Write(data)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil && filepath.Dir(*out) != "." {
		return err
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		return err
	}
	fmt.Printf("imported %d candidate(s) -> %s\n", len(candidates), *out)
	return nil
}

func runMetrics(args []string) error {
	fs := flag.NewFlagSet("metrics", flag.ContinueOnError)
	runDir := fs.String("run", "", "run directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir := *runDir
	if dir == "" {
		return fmt.Errorf("--run is required")
	}
	data, err := os.ReadFile(filepath.Join(dir, "metrics.json"))
	if err != nil {
		return err
	}
	var m pipeline.Metrics
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	pretty, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(pretty))
	return nil
}

func printResult(res *pipeline.RunResult) {
	fmt.Printf("\n%-22s %-11s %-12s %s\n", "FINDING", "TIER", "CLASS", "TITLE")
	for _, f := range res.Findings {
		fmt.Printf("%-22s %-11s %-12s %s\n", f.ID, f.Tier, f.Class, f.Title)
		if f.Tier != pipeline.TierVerified {
			fmt.Printf("  reason: %s\n", f.Reason)
		}
	}
	m := res.Metrics
	fmt.Printf("\nfunnel: candidates=%d deduped=%d unique=%d verified=%d reproduced=%d flaky=%d unverified=%d rate=%.0f%% proofs/hour=%.1f avg=%dms\n",
		m.Candidates, m.Deduped, m.Unique, m.Verified, m.Reproduced, m.Flaky, m.Unverified,
		m.VerificationRate*100, m.ProofsPerHour, m.AvgFindingMS)
	fmt.Printf("run dir: %s\n", res.OutDir)
	fmt.Printf("recipes: %d\n", len(res.Recipes))
}
