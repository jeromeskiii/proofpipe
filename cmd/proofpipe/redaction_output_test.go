package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proofpipe/pipeline"
)

// Reject the request before any network or proof execution; only exercise the
// reporting boundary and its raw-output opt-out.
type redactionFailureContract struct{}

func (redactionFailureContract) Class() string { return "redaction-only" }
func (redactionFailureContract) Plan(c pipeline.Candidate, _ pipeline.PlanContext) (pipeline.ProofPlan, error) {
	return pipeline.ProofPlan{}, fmt.Errorf("synthetic request error: %s", c.Request.URL)
}

func TestRedactionCLIReasonAndFindingsFile(t *testing.T) {
	for _, noRedact := range []bool{false, true} {
		t.Run(fmt.Sprintf("raw=%t", noRedact), func(t *testing.T) {
			const secret = "synthetic-cli-url-token"
			dir := t.TempDir()
			res, err := pipeline.New(pipeline.Config{
				OutDir: dir, NoRedact: noRedact,
				Contracts: []pipeline.Contract{redactionFailureContract{}},
			}).Run(context.Background(), []pipeline.Candidate{{
				ID: "privacy-regression", Class: "redaction-only",
				Request: pipeline.Request{URL: "https://example.invalid/?token=" + secret},
			}})
			if err != nil {
				t.Fatal(err)
			}
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer w.Close()
			original := os.Stdout
			defer func() { os.Stdout = original }()
			os.Stdout = w
			printResult(res)
			os.Stdout = original
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			output, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(dir, "findings.json"))
			if err != nil {
				t.Fatal(err)
			}
			for _, text := range []string{string(output), string(data), res.Findings[0].Reason} {
				if strings.Contains(text, secret) != noRedact {
					t.Error("raw-output policy was not honored by CLI or persisted findings")
				}
				if !strings.Contains(text, "synthetic request error:") {
					t.Error("redaction discarded diagnostic context")
				}
			}
		})
	}
}
