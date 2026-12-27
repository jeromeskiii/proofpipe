// Command proofpipe is the CLI for the web proof pipeline.
package main

import (
	"context"
	"encoding/json"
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
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `proofpipe - web proof pipeline (candidate -> validated proof)

Usage:
  proofpipe demo   [--out runs/demo] [--workers 4] [--app demo/vulnapp.py]
  proofpipe import --har traffic.har --class sqli --point query:q [--url-substr /search]
  proofpipe import --har flow.har --chain --extract '#1:token=...' --class idor --point query:id
  proofpipe import --raw request.txt --base-url https://target.test --class xss --point query:q
  proofpipe verify --input candidates.json [--session session.json] [--scope host] [--out runs/verify]
  proofpipe metrics --run runs/demo

Commands:
  demo     start the local vulnerable app, run all 6 web contracts end to end
  import   turn captured HAR traffic or a raw HTTP request into candidates
  verify   verify candidates from a JSON file against live targets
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

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	input := fs.String("input", "", "candidates JSON file (array or {\"candidates\": [...]})")
	out := fs.String("out", "runs/verify", "run output directory")
	workers := fs.Int("workers", 4, "parallel verifier workers")
	timeout := fs.Duration("timeout", 10*time.Second, "per-request timeout")
	recipeDir := fs.String("recipes", "", "recipe directory (defaults to the run directory)")
	sessionPath := fs.String("session", "", "session JSON file: headers, cookies, optional login request")
	var headerFlags stringList
	fs.Var(&headerFlags, "header", "extra default header 'Name: value' (repeatable)")
	insecure := fs.Bool("insecure", false, "skip TLS verification (self-signed targets)")
	proxy := fs.String("proxy", "", "HTTP proxy URL for replays, e.g. http://127.0.0.1:8080")
	scope := fs.String("scope", "", "comma-separated allowed hosts, e.g. target.test,*.target.test")
	callbackListen := fs.String("callback-listen", "127.0.0.1:0", "address for the local SSRF callback listener")
	callbackURL := fs.String("callback-url", "", "public/tunnel URL forwarding to --callback-listen for remote targets")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" {
		return fmt.Errorf("--input is required")
	}
	data, err := os.ReadFile(*input)
	if err != nil {
		return err
	}
	candidates, err := parseCandidates(data)
	if err != nil {
		return err
	}
	session, err := buildSession(*sessionPath, headerFlags)
	if err != nil {
		return err
	}
	client, err := pipeline.NewHTTPClient(*insecure, *proxy)
	if err != nil {
		return err
	}
	var allowed []string
	for _, h := range strings.Split(*scope, ",") {
		if h = strings.TrimSpace(h); h != "" {
			allowed = append(allowed, h)
		}
	}
	res, err := pipeline.New(pipeline.Config{
		OutDir:          *out,
		RecipeDir:       *recipeDir,
		Workers:         *workers,
		Timeout:         *timeout,
		Client:          client,
		Session:         session,
		AllowedHosts:    allowed,
		CallbackListen:  *callbackListen,
		CallbackBaseURL: *callbackURL,
	}).Run(context.Background(), candidates)
	if err != nil {
		return err
	}
	printResult(res)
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
	class := fs.String("class", "", "vulnerability class: sqli, xss, ssrf, idor, auth_bypass, rce")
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
		Class:      *class,
		Point:      *point,
		Severity:   *severity,
		Stack:      *stack,
		ID:         *id,
		Title:      *title,
		URLSubstr:  *urlSubstr,
		Payload:    *payload,
		Marker:     *marker,
		OtherID:    *otherID,
		Negative:   *negative,
		Chain:      *chain,
		TargetStep: *targetStep,
		Extracts:   extractFlags,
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
