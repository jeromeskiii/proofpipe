package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"proofpipe/pipeline"
)

const (
	doctorOK   = "ok"
	doctorWarn = "warn"
	doctorFail = "fail"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

type doctorReport struct {
	Version string        `json:"version"`
	OK      bool          `json:"ok"`
	Checks  []doctorCheck `json:"checks"`
}

type doctorEnv struct {
	mcpConfigPath string
	strixConfig   string
	serverName    string
	selfBinary    string
	lookPath      func(string) (string, error)
	runCmd        func(context.Context, string, ...string) (string, error)
	getenv        func(string) string
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	configFlag := fs.String("config", "", "MCP config path (default $STRIX_MCP_CONFIG or ~/.strix/mcp-servers.json)")
	name := fs.String("name", defaultProofpipeMCPName, "MCP server name expected in Strix config")
	asJSON := fs.Bool("json", false, "output report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	mcpPath, err := resolveStrixMCPConfigPath(*configFlag)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("locate home directory: %w", err)
	}
	selfBin, err := resolveSelfBinary("")
	if err != nil {
		return err
	}
	report := runDoctorChecks(doctorEnv{
		mcpConfigPath: mcpPath,
		strixConfig:   filepath.Join(home, ".strix", "cli-config.json"),
		serverName:    strings.TrimSpace(*name),
		selfBinary:    selfBin,
		lookPath:      exec.LookPath,
		runCmd:        defaultDoctorRunCmd,
		getenv:        os.Getenv,
	})
	if *asJSON {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if _, err := os.Stdout.Write(data); err != nil {
			return err
		}
	} else {
		printDoctorReport(report)
	}
	if !report.OK {
		return &exitError{code: 1, msg: "doctor found one or more failing checks"}
	}
	return nil
}

func defaultDoctorRunCmd(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func runDoctorChecks(env doctorEnv) doctorReport {
	if env.serverName == "" {
		env.serverName = defaultProofpipeMCPName
	}
	checks := []doctorCheck{
		checkBinary(env),
		checkDocker(env),
		checkStrixCLI(env),
		checkStrixConfig(env),
		checkStrixMCPConfig(env),
	}
	if caido := firstNonEmpty(env.getenv("CAIDO_URL"), env.getenv("STRIX_CAIDO_URL")); caido != "" {
		checks = append(checks, doctorCheck{
			Name:   "caido",
			Status: doctorOK,
			Detail: "configured via env: " + caido,
		})
	}
	ok := true
	for _, c := range checks {
		if c.Status == doctorFail {
			ok = false
			break
		}
	}
	return doctorReport{
		Version: pipeline.Version,
		OK:      ok,
		Checks:  checks,
	}
}

func checkBinary(env doctorEnv) doctorCheck {
	detail := fmt.Sprintf("proofpipe %s at %s", pipeline.Version, env.selfBinary)
	if isTempGoBuild(env.selfBinary) {
		return doctorCheck{
			Name:   "binary",
			Status: doctorWarn,
			Detail: detail + " (temporary go-build binary)",
			Fix:    "build a permanent binary (e.g. go build -o proofpipe ./cmd/proofpipe) before registering with Strix",
		}
	}
	pathBin, err := env.lookPath("proofpipe")
	if err != nil {
		return doctorCheck{
			Name:   "binary",
			Status: doctorOK,
			Detail: detail + " (not on PATH)",
		}
	}
	resolvedPathBin := pathBin
	if r, rerr := filepath.EvalSymlinks(pathBin); rerr == nil {
		resolvedPathBin = r
	}
	if resolvedPathBin != env.selfBinary {
		return doctorCheck{
			Name:   "binary",
			Status: doctorWarn,
			Detail: fmt.Sprintf("%s (PATH resolves to %s)", detail, resolvedPathBin),
			Fix:    "remove the stale copy or ensure PATH points at the binary you want to run",
		}
	}
	return doctorCheck{
		Name:   "binary",
		Status: doctorOK,
		Detail: detail + " (on PATH)",
	}
}

func checkDocker(env doctorEnv) doctorCheck {
	dockerPath, err := env.lookPath("docker")
	if err != nil {
		return doctorCheck{
			Name:   "docker",
			Status: doctorFail,
			Detail: "docker not found on PATH",
			Fix:    "install Docker Desktop or Docker Engine (required by Strix scans)",
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ver, err := env.runCmd(ctx, dockerPath, "info", "--format", "{{.ServerVersion}}")
	if err != nil || strings.TrimSpace(ver) == "" {
		return doctorCheck{
			Name:   "docker",
			Status: doctorFail,
			Detail: fmt.Sprintf("docker found at %s, but daemon is not reachable", dockerPath),
			Fix:    "start Docker and retry `proofpipe doctor`",
		}
	}
	return doctorCheck{
		Name:   "docker",
		Status: doctorOK,
		Detail: fmt.Sprintf("running (server %s)", strings.TrimSpace(ver)),
	}
}

func checkStrixCLI(env doctorEnv) doctorCheck {
	strixPath, err := env.lookPath("strix")
	if err != nil {
		return doctorCheck{
			Name:   "strix",
			Status: doctorWarn,
			Detail: "strix not found on PATH",
			Fix:    "install Strix (curl -sSL https://strix.ai/install | bash) to run live scans with proofpipe MCP",
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ver, err := env.runCmd(ctx, strixPath, "--version")
	detail := strixPath
	if err == nil && ver != "" {
		line, _, _ := strings.Cut(ver, "\n")
		detail = fmt.Sprintf("%s (%s)", strings.TrimSpace(line), strixPath)
	}
	return doctorCheck{
		Name:   "strix",
		Status: doctorOK,
		Detail: detail,
	}
}

func checkStrixConfig(env doctorEnv) doctorCheck {
	envMap := map[string]string{}
	fileState := "missing"
	modeWarn := ""
	if info, err := os.Stat(env.strixConfig); err == nil {
		fileState = "present"
		if info.Mode().Perm()&0o077 != 0 {
			modeWarn = fmt.Sprintf(" (mode %04o; expected 0600)", info.Mode().Perm())
		}
		data, rerr := os.ReadFile(env.strixConfig)
		if rerr != nil {
			return doctorCheck{
				Name:   "strix-config",
				Status: doctorWarn,
				Detail: fmt.Sprintf("%s unreadable: %v", env.strixConfig, rerr),
			}
		}
		var parsed struct {
			Env map[string]string `json:"env"`
		}
		if uerr := json.Unmarshal(data, &parsed); uerr != nil {
			return doctorCheck{
				Name:   "strix-config",
				Status: doctorFail,
				Detail: fmt.Sprintf("%s is invalid JSON: %v", env.strixConfig, uerr),
				Fix:    "fix or remove the malformed JSON file",
			}
		}
		envMap = parsed.Env
	}

	model, modelSrc := lookupConfigVar(env.getenv, envMap, "STRIX_LLM")
	apiKey, keySrc := lookupConfigVar(env.getenv, envMap, "LLM_API_KEY", "OPENAI_API_KEY")

	if model == "" {
		return doctorCheck{
			Name:   "strix-config",
			Status: doctorWarn,
			Detail: fmt.Sprintf("%s %s; STRIX_LLM not set%s", env.strixConfig, fileState, modeWarn),
			Fix:    "set STRIX_LLM (and LLM_API_KEY if required) before running Strix",
		}
	}
	keyState := "not set"
	if apiKey != "" {
		keyState = "set (" + keySrc + ")"
	}
	detail := fmt.Sprintf("STRIX_LLM=%s (%s), API key=%s%s", model, modelSrc, keyState, modeWarn)
	if modeWarn != "" {
		return doctorCheck{
			Name:   "strix-config",
			Status: doctorWarn,
			Detail: detail,
			Fix:    fmt.Sprintf("chmod 600 %s", env.strixConfig),
		}
	}
	if apiKey == "" && !strings.HasPrefix(strings.ToLower(model), "chatgpt/") {
		return doctorCheck{
			Name:   "strix-config",
			Status: doctorWarn,
			Detail: detail,
			Fix:    "set LLM_API_KEY in env or ~/.strix/cli-config.json (unless your provider uses ambient credentials)",
		}
	}
	return doctorCheck{
		Name:   "strix-config",
		Status: doctorOK,
		Detail: detail,
	}
}

func checkStrixMCPConfig(env doctorEnv) doctorCheck {
	entries, _, exists, err := readStrixMCPEntries(env.mcpConfigPath)
	if err != nil {
		return doctorCheck{
			Name:   "mcp-config",
			Status: doctorFail,
			Detail: err.Error(),
			Fix:    "fix the JSON array in " + env.mcpConfigPath,
		}
	}
	if !exists {
		return doctorCheck{
			Name:   "mcp-config",
			Status: doctorFail,
			Detail: env.mcpConfigPath + " not found",
			Fix:    "run `proofpipe setup strix`",
		}
	}
	var match *strixMCPEntry
	for _, raw := range entries {
		var e strixMCPEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			continue
		}
		if e.Name == env.serverName {
			copied := e
			match = &copied
			break
		}
	}
	if match == nil {
		return doctorCheck{
			Name:   "mcp-config",
			Status: doctorFail,
			Detail: fmt.Sprintf("no %q entry in %s (%d server(s))", env.serverName, env.mcpConfigPath, len(entries)),
			Fix:    "run `proofpipe setup strix`",
		}
	}
	if match.Transport != "stdio" {
		return doctorCheck{
			Name:   "mcp-config",
			Status: doctorWarn,
			Detail: fmt.Sprintf("%q in %s uses transport %q (expected stdio)", env.serverName, env.mcpConfigPath, match.Transport),
			Fix:    "run `proofpipe setup strix` to register the local stdio binary",
		}
	}
	if match.Command == "" {
		return doctorCheck{
			Name:   "mcp-config",
			Status: doctorFail,
			Detail: fmt.Sprintf("%q in %s has empty command", env.serverName, env.mcpConfigPath),
			Fix:    "run `proofpipe setup strix`",
		}
	}
	info, err := os.Stat(match.Command)
	if err != nil {
		return doctorCheck{
			Name:   "mcp-config",
			Status: doctorFail,
			Detail: fmt.Sprintf("%q command %s does not exist", env.serverName, match.Command),
			Fix:    "run `proofpipe setup strix` to update the binary path",
		}
	}
	if info.IsDir() || info.Mode().Perm()&0o111 == 0 {
		return doctorCheck{
			Name:   "mcp-config",
			Status: doctorFail,
			Detail: fmt.Sprintf("%q command %s is not executable", env.serverName, match.Command),
			Fix:    fmt.Sprintf("chmod +x %s", match.Command),
		}
	}
	if !slices.Contains(match.Args, "mcp") {
		return doctorCheck{
			Name:   "mcp-config",
			Status: doctorFail,
			Detail: fmt.Sprintf("%q args %v missing \"mcp\"", env.serverName, match.Args),
			Fix:    "run `proofpipe setup strix`",
		}
	}
	resolvedCmd := match.Command
	if r, rerr := filepath.EvalSymlinks(match.Command); rerr == nil {
		resolvedCmd = r
	}
	if resolvedCmd != env.selfBinary {
		return doctorCheck{
			Name:   "mcp-config",
			Status: doctorWarn,
			Detail: fmt.Sprintf("%q registered at %s (current binary is %s)", env.serverName, match.Command, env.selfBinary),
			Fix:    "run `proofpipe setup strix` to point Strix at this binary",
		}
	}
	return doctorCheck{
		Name:   "mcp-config",
		Status: doctorOK,
		Detail: fmt.Sprintf("%q registered in %s -> %s %s", env.serverName, env.mcpConfigPath, match.Command, strings.Join(match.Args, " ")),
	}
}

func lookupConfigVar(getenv func(string) string, fileEnv map[string]string, names ...string) (string, string) {
	for _, n := range names {
		if v := strings.TrimSpace(getenv(n)); v != "" {
			return v, "env"
		}
	}
	for _, n := range names {
		if v := strings.TrimSpace(fileEnv[n]); v != "" {
			return v, "cli-config.json"
		}
	}
	return "", ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func printDoctorReport(report doctorReport) {
	for _, c := range report.Checks {
		tag := "[ok]  "
		switch c.Status {
		case doctorWarn:
			tag = "[warn]"
		case doctorFail:
			tag = "[fail]"
		}
		fmt.Printf("%s %-12s %s\n", tag, c.Name, c.Detail)
		if c.Fix != "" {
			fmt.Printf("       fix: %s\n", c.Fix)
		}
	}
}
