package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"proofpipe/pipeline"
)

func TestRunSarifCommand(t *testing.T) {
	dir := t.TempDir()
	findings := []pipeline.Finding{
		{ID: "f1", CandidateID: "c1", Class: "sqli", Title: "SQLi", Severity: "high", Point: "query:q", Tier: pipeline.TierVerified},
		{ID: "f2", CandidateID: "c2", Class: "xss", Title: "XSS", Severity: "medium", Point: "query:q", Tier: pipeline.TierCandidate, Reason: "not proven"},
	}
	data, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "findings.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "nested", "findings.sarif")
	if err := runSarif([]string{"--input", dir, "--out", out, "--verified-only"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var log pipeline.SARIFLog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 || log.Runs[0].Results[0].RuleID != "sqli" {
		t.Fatalf("results = %+v", log)
	}
}
