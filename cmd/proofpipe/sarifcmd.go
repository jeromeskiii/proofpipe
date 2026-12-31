package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"proofpipe/pipeline"
)

func runSarif(args []string) error {
	fs := flag.NewFlagSet("sarif", flag.ContinueOnError)
	input := fs.String("input", "", "findings.json or run directory")
	out := fs.String("out", "", "output SARIF file (default <run>/findings.sarif; '-' for stdout)")
	verifiedOnly := fs.Bool("verified-only", false, "include only verified findings")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*input) == "" {
		return fmt.Errorf("--input is required")
	}
	findings, err := pipeline.LoadFindings(*input)
	if err != nil {
		return err
	}
	if *verifiedOnly {
		filtered := make([]pipeline.Finding, 0, len(findings))
		for _, f := range findings {
			if f.Tier == pipeline.TierVerified {
				filtered = append(filtered, f)
			}
		}
		findings = filtered
	}
	target := strings.TrimSpace(*out)
	if target == "" {
		if st, err := os.Stat(*input); err == nil && st.IsDir() {
			target = filepath.Join(*input, "findings.sarif")
		} else {
			target = "-"
		}
	}
	if target == "-" {
		data, err := json.MarshalIndent(pipeline.BuildSARIF(findings), "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		_, err = os.Stdout.Write(data)
		return err
	}
	if err := pipeline.WriteSARIF(target, findings, false); err != nil {
		return err
	}
	fmt.Printf("wrote %d SARIF result(s) -> %s\n", len(findings), target)
	return nil
}
