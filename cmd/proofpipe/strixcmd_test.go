package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunStrixSummary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "strix-probe") {
			_, _ = w.Write([]byte(q))
			return
		}
		_, _ = w.Write([]byte("clean"))
	}))
	defer srv.Close()
	runDir := t.TempDir()
	findings := `[
	  {"id":"vuln-0001","title":"Reflected XSS","severity":"medium","cwe":"CWE-79","endpoint":"/greet?q=hi","finding_class":"dynamic"},
	  {"id":"vuln-0002","title":"CVE in dep","severity":"high","finding_class":"dependency_cve"}
	]`
	if err := os.WriteFile(filepath.Join(runDir, "vulnerabilities.json"), []byte(findings), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	err := runStrix([]string{
		"--run", runDir, "--base-url", srv.URL, "--payload", "strix-probe",
		"--out", outDir, "--workers", "1", "--timeout", "2s",
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "strix-triage.json"))
	if err != nil {
		t.Fatalf("missing strix-triage.json: %v", err)
	}
	var summary strixSummary
	if err := json.Unmarshal(data, &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Reported != 2 || summary.Candidates != 1 || summary.Skipped != 1 || summary.Verified != 1 || summary.Unverified != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(summary.SkippedFindings) != 1 || summary.SkippedFindings[0].FindingID != "vuln-0002" {
		t.Fatalf("skipped findings = %+v", summary.SkippedFindings)
	}
	var gotFindings []map[string]any
	fdata, err := os.ReadFile(filepath.Join(outDir, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(fdata, &gotFindings); err != nil {
		t.Fatal(err)
	}
	if len(gotFindings) != 1 || gotFindings[0]["tier"] != "verified" {
		t.Fatalf("findings = %+v", gotFindings)
	}
}
