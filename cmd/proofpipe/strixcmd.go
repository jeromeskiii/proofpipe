package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"proofpipe/pipeline"
)

type strixSummary struct {
	RunPath         string                  `json:"run_path"`
	Reported        int                     `json:"reported"`
	Candidates      int                     `json:"candidates"`
	Captured        int                     `json:"captured"`
	Skipped         int                     `json:"skipped"`
	Verified        int                     `json:"verified"`
	Reproduced      int                     `json:"reproduced"`
	Flaky           int                     `json:"flaky"`
	Unverified      int                     `json:"unverified"`
	RunDir          string                  `json:"run_dir"`
	SkippedFindings []pipeline.StrixSkipped `json:"skipped_findings,omitempty"`
	Warnings        []string                `json:"warnings,omitempty"`
}

func runStrix(args []string) error {
	fs := flag.NewFlagSet("strix", flag.ContinueOnError)
	opts := verifyOpts{}
	run := fs.String("run", "", "Strix run directory or vulnerabilities.json")
	harPath := fs.String("har", "", "captured traffic HAR to join findings to real requests")
	caidoURL, caidoToken := defaultCaido(), defaultCaidoToken()
	fs.StringVar(&caidoURL, "caido-url", caidoURL, "Caido instance URL to fetch Strix http_exchange_ids (env CAIDO_URL/STRIX_CAIDO_URL)")
	fs.StringVar(&caidoToken, "caido-token", caidoToken, "Caido bearer token (optional; guest login when empty, env CAIDO_TOKEN)")
	fs.BoolVar(&opts.failOnUnverified, "fail-on-unverified", false, "exit 3 if any finding is not verified")
	fs.StringVar(&opts.out, "out", "", "run output directory (default runs/strix, or <env>/runs/<run-id> with --env)")
	fs.StringVar(&opts.baseURL, "base-url", "", "base URL for relative endpoints in Strix findings")
	fs.StringVar(&opts.recipeDir, "recipes", "", "recipe directory (defaults to the run directory or env dir)")
	fs.IntVar(&opts.workers, "workers", 0, "parallel verifier workers (default 4, or env workers)")
	fs.DurationVar(&opts.timeout, "timeout", 0, "per-request timeout (default 10s, or env timeout)")
	fs.StringVar(&opts.sessionPath, "session", "", "session JSON file: headers, cookies, optional login request")
	var headerFlags stringList
	fs.Var(&headerFlags, "header", "extra default header 'Name: value' (repeatable)")
	fs.BoolVar(&opts.insecure, "insecure", false, "skip TLS verification (self-signed targets)")
	fs.BoolVar(&opts.noRedact, "no-redact", false, "do not redact sensitive headers/secrets in stored evidence")
	fs.StringVar(&opts.proxy, "proxy", "", "HTTP proxy URL for replays, e.g. http://127.0.0.1:8080")
	scope := fs.String("scope", "", "comma-separated allowed hosts, e.g. target.test,*.target.test")
	fs.StringVar(&opts.callbackListen, "callback-listen", "", "address for the local SSRF callback listener (default 127.0.0.1:0)")
	fs.StringVar(&opts.callbackURL, "callback-url", "", "public/tunnel URL forwarding to --callback-listen for remote targets")
	fs.StringVar(&opts.envPath, "env", "", "per-target environment directory or environment.json")
	class := fs.String("class", "", "override inferred class for every finding")
	point := fs.String("point", "", "override inferred injection point for every finding")
	payload := fs.String("payload", "", "hint.payload override")
	marker := fs.String("marker", "", "hint.marker override")
	otherID := fs.String("other-id", "", "hint.other_id for idor")
	negative := fs.String("negative", "", "hint.negative override")
	technique := fs.String("technique", "", "sqli technique: error, boolean, or time")
	dialect := fs.String("dialect", "", "sqli time-based dialect")
	delayMS := fs.String("delay-ms", "", "sqli time-based sleep milliseconds")
	truePayload := fs.String("true-payload", "", "sqli boolean hint.true_payload")
	falsePayload := fs.String("false-payload", "", "sqli boolean hint.false_payload")
	stack := fs.String("stack", "", "tech stack label for recipes")
	severity := fs.String("severity", "", "severity override for every finding")
	urlSubstr := fs.String("url-substr", "", "only import findings whose endpoint contains this")
	if err := fs.Parse(args); err != nil {
		return err
	}
	opts.headers = headerFlags
	if strings.TrimSpace(*run) == "" {
		return fmt.Errorf("--run is required")
	}
	for _, h := range strings.Split(*scope, ",") {
		if h = strings.TrimSpace(h); h != "" {
			opts.allowed = append(opts.allowed, h)
		}
	}
	imp, err := pipeline.ImportStrixRun(*run, pipeline.ImportOptions{
		Class:        *class,
		Point:        *point,
		BaseURL:      opts.baseURL,
		HARPath:      *harPath,
		CaidoURL:     caidoURL,
		CaidoToken:   caidoToken,
		Severity:     *severity,
		Stack:        *stack,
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
	})
	if err != nil {
		return err
	}
	ctx := context.Background()
	var cfg pipeline.Config
	if opts.envPath != "" {
		var cleanup func()
		cfg, _, cleanup, err = upEnv(ctx, opts)
		if err != nil {
			return err
		}
		defer cleanup()
	} else {
		cfg, err = standaloneConfig(opts, "runs/strix")
		if err != nil {
			return err
		}
	}
	res, err := pipeline.New(cfg).Run(ctx, imp.Candidates)
	if err != nil {
		return err
	}
	summary := strixSummary{
		RunPath:         imp.RunPath,
		Reported:        imp.Findings,
		Candidates:      len(imp.Candidates),
		Captured:        imp.Captured,
		Skipped:         len(imp.Skipped),
		Verified:        res.Metrics.Verified,
		Reproduced:      res.Metrics.Reproduced,
		Flaky:           res.Metrics.Flaky,
		Unverified:      res.Metrics.Unverified,
		RunDir:          res.OutDir,
		SkippedFindings: imp.Skipped,
		Warnings:        imp.Warnings,
	}
	if err := (&pipeline.Store{Dir: res.OutDir}).WriteJSON("strix-triage.json", summary); err != nil {
		return err
	}
	fmt.Printf("strix run: %s\n", imp.RunPath)
	fmt.Printf("reported %d -> candidates %d (captured %d) -> verified %d, flaky %d, reproduced %d, unverified %d\n",
		summary.Reported, summary.Candidates, summary.Captured,
		summary.Verified, summary.Flaky, summary.Reproduced, summary.Unverified)
	if len(imp.Warnings) > 0 {
		for _, w := range imp.Warnings {
			fmt.Fprintf(os.Stderr, "warning: %s\n", w)
		}
	}
	if len(imp.Skipped) > 0 {
		fmt.Printf("skipped %d finding(s):\n", len(imp.Skipped))
		for _, s := range imp.Skipped {
			fmt.Printf("  %s: %s (%s)\n", s.FindingID, s.Title, s.Reason)
		}
	}
	printResult(res)
	return verifyGate(res, opts.failOnUnverified)
}
