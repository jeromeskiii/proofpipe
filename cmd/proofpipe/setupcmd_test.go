package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupStrixCreateMergeDryRunRemove(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "nested", "mcp-servers.json")
	binA := filepath.Join(dir, "proofpipe-a")
	binB := filepath.Join(dir, "proofpipe-b")
	for _, b := range []string{binA, binB} {
		if err := os.WriteFile(b, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Dry run does not create the file.
	if err := runSetup([]string{"strix", "--config", cfgPath, "--binary", binA, "--dry-run"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create %s", cfgPath)
	}

	// Create new config with 0600 permissions.
	if err := runSetup([]string{"strix", "--config", cfgPath, "--binary", binA}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %04o, want 0600", info.Mode().Perm())
	}

	// Seed an unrelated server with extra fields plus a duplicate proofpipe entry.
	seed := `[
  {
    "name": "github",
    "transport": "http",
    "url": "https://api.example.com/mcp",
    "auth": {"kind": "bearer", "token": "secret-token"}
  },
  {"name": "proofpipe", "transport": "stdio", "command": "/old/proofpipe", "args": ["mcp"]},
  {"name": "proofpipe", "transport": "stdio", "command": "/dup/proofpipe", "args": ["mcp"]}
]`
	if err := os.WriteFile(cfgPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	// Update preserves unrelated server and deduplicates proofpipe.
	if err := runSetup([]string{"strix", "--config", cfgPath, "--binary", binB}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]any
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2: %s", len(entries), string(raw))
	}
	if entries[0]["name"] != "github" {
		t.Fatalf("first entry = %v, want github", entries[0])
	}
	auth, ok := entries[0]["auth"].(map[string]any)
	if !ok || auth["token"] != "secret-token" {
		t.Fatalf("github auth not preserved: %v", entries[0]["auth"])
	}
	if entries[1]["name"] != "proofpipe" || entries[1]["transport"] != "stdio" {
		t.Fatalf("proofpipe entry = %v", entries[1])
	}
	wantBinB, _ := filepath.EvalSymlinks(binB)
	if wantBinB == "" {
		wantBinB = binB
	}
	if entries[1]["command"] != wantBinB {
		t.Fatalf("command = %v, want %v", entries[1]["command"], wantBinB)
	}

	// Remove deletes proofpipe while keeping github.
	if err := runSetup([]string{"strix", "--config", cfgPath, "--remove"}); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0]["name"] != "github" {
		t.Fatalf("after remove entries = %v", entries)
	}
}

func TestSetupStrixRefusesInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp-servers.json")
	if err := os.WriteFile(cfgPath, []byte(`{"not":"an array"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runSetup([]string{"strix", "--config", cfgPath, "--binary", "/bin/echo"}); err == nil {
		t.Fatal("expected error for non-array JSON")
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"not":"an array"}` {
		t.Fatalf("invalid config was modified: %q", string(raw))
	}
}

func TestDoctorChecks(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "proofpipe")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	resolvedBin, _ := filepath.EvalSymlinks(bin)
	if resolvedBin == "" {
		resolvedBin = bin
	}
	mcpPath := filepath.Join(dir, "mcp-servers.json")
	strixCfg := filepath.Join(dir, "cli-config.json")

	entry := `[{"name":"proofpipe","transport":"stdio","command":` + strconvQuote(resolvedBin) + `,"args":["mcp"]}]`
	if err := os.WriteFile(mcpPath, []byte(entry), 0o600); err != nil {
		t.Fatal(err)
	}
	const fakeSecret = "sk-super-secret-value-12345"
	if err := os.WriteFile(strixCfg, []byte(`{"env":{"STRIX_LLM":"openrouter/test","LLM_API_KEY":"`+fakeSecret+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	okEnv := doctorEnv{
		mcpConfigPath: mcpPath,
		strixConfig:   strixCfg,
		serverName:    "proofpipe",
		selfBinary:    resolvedBin,
		lookPath: func(name string) (string, error) {
			switch name {
			case "proofpipe":
				return resolvedBin, nil
			case "docker":
				return "/usr/local/bin/docker", nil
			case "strix":
				return "/usr/local/bin/strix", nil
			default:
				return "", errors.New("not found")
			}
		},
		runCmd: func(_ context.Context, name string, args ...string) (string, error) {
			if strings.HasSuffix(name, "docker") {
				return "27.5.1", nil
			}
			if strings.HasSuffix(name, "strix") {
				return "strix 1.8.1", nil
			}
			return "", errors.New("unexpected command")
		},
		getenv: func(string) string { return "" },
	}

	rep := runDoctorChecks(okEnv)
	if !rep.OK {
		t.Fatalf("expected ok report, got %+v", rep)
	}
	repJSON, _ := json.Marshal(rep)
	if strings.Contains(string(repJSON), fakeSecret) {
		t.Fatalf("doctor leaked API key in output: %s", string(repJSON))
	}
	for _, c := range rep.Checks {
		if c.Status != doctorOK {
			t.Fatalf("check %s = %s (%s), want ok", c.Name, c.Status, c.Detail)
		}
	}

	// Failing docker and missing MCP config.
	badEnv := okEnv
	badEnv.mcpConfigPath = filepath.Join(dir, "missing.json")
	badEnv.runCmd = func(_ context.Context, name string, _ ...string) (string, error) {
		if strings.HasSuffix(name, "docker") {
			return "", errors.New("cannot connect")
		}
		return "strix 1.8.1", nil
	}
	badRep := runDoctorChecks(badEnv)
	if badRep.OK {
		t.Fatalf("expected failing report, got %+v", badRep)
	}
	status := map[string]string{}
	for _, c := range badRep.Checks {
		status[c.Name] = c.Status
	}
	if status["docker"] != doctorFail || status["mcp-config"] != doctorFail {
		t.Fatalf("statuses = %v", status)
	}

	// Different registered binary yields a warning, not a failure.
	otherBin := filepath.Join(dir, "other-proofpipe")
	if err := os.WriteFile(otherBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	warnEnv := okEnv
	warnEnv.selfBinary = otherBin
	warnEnv.lookPath = func(name string) (string, error) {
		if name == "docker" {
			return "/usr/local/bin/docker", nil
		}
		return "", errors.New("not found")
	}
	warnEnv.getenv = func(string) string { return "" }
	warnRep := runDoctorChecks(warnEnv)
	if !warnRep.OK {
		t.Fatalf("warnings should keep doctor OK: %+v", warnRep)
	}
	status = map[string]string{}
	for _, c := range warnRep.Checks {
		status[c.Name] = c.Status
	}
	if status["strix"] != doctorWarn || status["mcp-config"] != doctorWarn {
		t.Fatalf("expected warnings, got %v", status)
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
