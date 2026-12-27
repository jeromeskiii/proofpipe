// Command proofpipe is the CLI for the web proof pipeline.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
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
  proofpipe verify --input candidates.json [--out runs/verify] [--workers 4] [--timeout 10s]
  proofpipe metrics --run runs/demo

Commands:
  demo     start the local vulnerable app, run all 6 web contracts end to end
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
	res, err := pipeline.New(pipeline.Config{
		OutDir:    *out,
		RecipeDir: *recipeDir,
		Workers:   *workers,
		Timeout:   *timeout,
	}).Run(context.Background(), candidates)
	if err != nil {
		return err
	}
	printResult(res)
	return nil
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
