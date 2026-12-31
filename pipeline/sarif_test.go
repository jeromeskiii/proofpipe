package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildSARIF(t *testing.T) {
	findings := []Finding{
		{
			ID: "f-1", CandidateID: "c-1", Class: "sqli", Title: "SQL injection on /search", Severity: "high",
			Point: "query:q", Tier: TierVerified, Payload: "'",
			Evidence: []Evidence{{Sequence: "pos_1", Request: Request{Method: "GET", URL: "https://target.test/search?q='"}}},
		},
		{
			ID: "f-2", CandidateID: "c-2", Class: "xss", Title: "Reflected XSS", Severity: "medium",
			Point: "query:name", Tier: TierCandidate, Reason: "positive not proven",
			Evidence: []Evidence{{Sequence: "pos_1", Request: Request{Method: "GET", URL: "https://target.test/greet?name=x"}}},
		},
		{
			ID: "f-3", CandidateID: "c-3", Class: "sqli", Title: "SQLi copy", Severity: "critical",
			Point: "query:q", Tier: TierReproduced, Payload: "' OR 1=1--",
			Evidence: []Evidence{{Sequence: "pos_1", Request: Request{Method: "GET", URL: "https://target.test/search?q=x"}}},
		},
	}
	log := BuildSARIF(findings)
	if log.Version != "2.1.0" || log.Schema == "" || len(log.Runs) != 1 {
		t.Fatalf("log header = %+v", log)
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "proofpipe" || len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("driver = %+v", run.Tool.Driver)
	}
	if run.Tool.Driver.Rules[0].ID != "sqli" || run.Tool.Driver.Rules[1].ID != "xss" {
		t.Errorf("rules = %+v", run.Tool.Driver.Rules)
	}
	if len(run.Results) != 3 {
		t.Fatalf("results = %d, want 3", len(run.Results))
	}
	r0 := run.Results[0]
	if r0.RuleID != "sqli" || r0.RuleIndex != 0 || r0.Level != "error" {
		t.Errorf("result 0 = %+v", r0)
	}
	if !strings.Contains(r0.Message.Text, "verified") || !strings.Contains(r0.Message.Text, "SQL injection") {
		t.Errorf("result 0 message = %q", r0.Message.Text)
	}
	if r0.Properties["tier"] != "verified" || r0.Properties["verified"] != true {
		t.Errorf("result 0 props = %+v", r0.Properties)
	}
	if len(r0.Locations) != 1 || r0.Locations[0].PhysicalLocation.ArtifactLocation.URI != "https://target.test/search?q='" {
		t.Errorf("result 0 locations = %+v", r0.Locations)
	}
	if r0.Fingerprints["proofpipe/v1"] == "" {
		t.Error("missing fingerprint")
	}
	// Same class/point/path keep the same fingerprint despite payload changes.
	if r0.Fingerprints["proofpipe/v1"] != run.Results[2].Fingerprints["proofpipe/v1"] {
		t.Errorf("fingerprints differ: %q vs %q", r0.Fingerprints["proofpipe/v1"], run.Results[2].Fingerprints["proofpipe/v1"])
	}
	if run.Results[1].Level != "warning" || !strings.Contains(run.Results[1].Message.Text, "positive not proven") {
		t.Errorf("result 1 = %+v", run.Results[1])
	}
	data, err := json.Marshal(log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"$schema"`) {
		t.Errorf("missing schema: %s", data)
	}
}

func TestWriteSARIFVerifiedOnlyAndLoadFindings(t *testing.T) {
	dir := t.TempDir()
	findings := []Finding{
		{ID: "v", Class: "sqli", Title: "verified", Tier: TierVerified, Point: "query:q"},
		{ID: "c", Class: "xss", Title: "candidate", Tier: TierCandidate, Point: "query:name"},
	}
	data, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "findings.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFindings(dir)
	if err != nil || len(loaded) != 2 {
		t.Fatalf("LoadFindings = %v, %v", loaded, err)
	}
	out := filepath.Join(t.TempDir(), "out.sarif")
	if err := WriteSARIF(out, loaded, true); err != nil {
		t.Fatal(err)
	}
	var log SARIFLog
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 || log.Runs[0].Results[0].RuleID != "sqli" {
		t.Fatalf("verified-only SARIF = %+v", log)
	}
}

func TestPipelineRunWritesSARIF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "svg") {
			_, _ = w.Write([]byte(q))
			return
		}
		_, _ = w.Write([]byte("clean"))
	}))
	defer srv.Close()
	outDir := t.TempDir()
	cfg := Config{OutDir: outDir, Workers: 1, Timeout: 2 * time.Second, NoRedact: true}
	res, err := New(cfg).Run(context.Background(), []Candidate{{
		ID: "xss-1", Class: "xss", Title: "Reflected XSS", Severity: "medium", Point: "query:q",
		Request: Request{Method: "GET", URL: srv.URL + "/greet?q=hi"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Metrics.Verified != 1 {
		t.Fatalf("metrics = %+v", res.Metrics)
	}
	raw, err := os.ReadFile(filepath.Join(outDir, "findings.sarif"))
	if err != nil {
		t.Fatalf("missing findings.sarif: %v", err)
	}
	var log SARIFLog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 || log.Runs[0].Results[0].RuleID != "xss" {
		t.Fatalf("SARIF = %+v", log)
	}
}
