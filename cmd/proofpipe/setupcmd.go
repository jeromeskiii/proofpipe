package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultProofpipeMCPName  = "proofpipe"
	defaultProofpipeMCPNotes = "Proves web findings with replayable PoCs (verify_candidate) and replays recipes to prove fixes landed (replay_recipes)."
)

type strixMCPEntry struct {
	Name      string   `json:"name"`
	Transport string   `json:"transport"`
	Command   string   `json:"command,omitempty"`
	Args      []string `json:"args,omitempty"`
	URL       string   `json:"url,omitempty"`
	Notes     string   `json:"notes,omitempty"`
}

func runSetup(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: proofpipe setup strix [--config path] [--name proofpipe] [--binary path] [--dry-run] [--remove]")
	}
	switch args[0] {
	case "strix":
		return runSetupStrix(args[1:])
	default:
		return fmt.Errorf("unknown setup target %q (want strix)", args[0])
	}
}

func runSetupStrix(args []string) error {
	fs := flag.NewFlagSet("setup strix", flag.ContinueOnError)
	configFlag := fs.String("config", "", "MCP config path (default $STRIX_MCP_CONFIG or ~/.strix/mcp-servers.json)")
	name := fs.String("name", defaultProofpipeMCPName, "MCP server name in Strix config")
	binary := fs.String("binary", "", "path to proofpipe binary (default current executable)")
	dryRun := fs.Bool("dry-run", false, "print the resulting config without writing it")
	remove := fs.Bool("remove", false, "remove the proofpipe entry from the MCP config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	serverName := strings.TrimSpace(*name)
	if serverName == "" {
		return fmt.Errorf("--name cannot be empty")
	}
	cfgPath, err := resolveStrixMCPConfigPath(*configFlag)
	if err != nil {
		return err
	}
	entries, mode, exists, err := readStrixMCPEntries(cfgPath)
	if err != nil {
		return err
	}

	if *remove {
		next, removed := removeMCPEntry(entries, serverName)
		if !exists {
			fmt.Printf("not found: %s (nothing to remove)\n", cfgPath)
			return nil
		}
		if removed == 0 {
			fmt.Printf("no entry named %q in %s\n", serverName, cfgPath)
			return nil
		}
		data, err := marshalMCPEntries(next)
		if err != nil {
			return err
		}
		if *dryRun {
			fmt.Printf("would remove %q from %s (%d remaining):\n", serverName, cfgPath, len(next))
			_, err = os.Stdout.Write(data)
			return err
		}
		if err := writeFileAtomic(cfgPath, data, mode); err != nil {
			return err
		}
		fmt.Printf("removed %q from %s (%d remaining)\n", serverName, cfgPath, len(next))
		return nil
	}

	binPath, err := resolveSelfBinary(*binary)
	if err != nil {
		return err
	}
	if isTempGoBuild(binPath) {
		fmt.Fprintf(os.Stderr, "warning: %s looks like a temporary go-build binary; pass --binary /path/to/proofpipe or build a permanent binary first\n", binPath)
	}
	entry := strixMCPEntry{
		Name:      serverName,
		Transport: "stdio",
		Command:   binPath,
		Args:      []string{"mcp"},
		Notes:     defaultProofpipeMCPNotes,
	}
	rawEntry, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	next, action := upsertMCPEntry(entries, serverName, rawEntry)
	data, err := marshalMCPEntries(next)
	if err != nil {
		return err
	}
	if *dryRun {
		fmt.Printf("would %s %q in %s:\n", action, serverName, cfgPath)
		_, err = os.Stdout.Write(data)
		return err
	}
	if err := writeFileAtomic(cfgPath, data, mode); err != nil {
		return err
	}
	fmt.Printf("%s %q in %s -> %s mcp\n", pastTenseAction(action), serverName, cfgPath, binPath)
	return nil
}

func resolveStrixMCPConfigPath(override string) (string, error) {
	if p := strings.TrimSpace(override); p != "" {
		return expandHome(p)
	}
	if p := strings.TrimSpace(os.Getenv("STRIX_MCP_CONFIG")); p != "" {
		return expandHome(p)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locate home directory: %w", err)
	}
	return filepath.Join(home, ".strix", "mcp-servers.json"), nil
}

func expandHome(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("locate home directory: %w", err)
		}
		if p == "~" {
			return home, nil
		}
		p = filepath.Join(home, p[2:])
	}
	return filepath.Abs(p)
}

func readStrixMCPEntries(path string) ([]json.RawMessage, os.FileMode, bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0o600, false, nil
		}
		return nil, 0, false, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, true, err
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, 0, true, fmt.Errorf("parse %s as JSON array: %w", path, err)
	}
	if entries == nil {
		return nil, 0, true, fmt.Errorf("%s must contain a JSON array of MCP server entries", path)
	}
	return entries, info.Mode().Perm(), true, nil
}

func mcpEntryName(raw json.RawMessage) string {
	var meta struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return ""
	}
	return meta.Name
}

func upsertMCPEntry(entries []json.RawMessage, name string, raw json.RawMessage) ([]json.RawMessage, string) {
	out := make([]json.RawMessage, 0, len(entries)+1)
	replaced := false
	for _, e := range entries {
		if mcpEntryName(e) == name {
			if !replaced {
				out = append(out, raw)
				replaced = true
			}
			continue
		}
		out = append(out, e)
	}
	if !replaced {
		return append(out, raw), "add"
	}
	return out, "update"
}

func removeMCPEntry(entries []json.RawMessage, name string) ([]json.RawMessage, int) {
	out := make([]json.RawMessage, 0, len(entries))
	removed := 0
	for _, e := range entries {
		if mcpEntryName(e) == name {
			removed++
			continue
		}
		out = append(out, e)
	}
	return out, removed
}

func marshalMCPEntries(entries []json.RawMessage) ([]byte, error) {
	if entries == nil {
		entries = []json.RawMessage{}
	}
	// Re-decode into generic values so indentation stays uniform even when
	// existing entries were compact or formatted differently.
	decoded := make([]any, 0, len(entries))
	for _, e := range entries {
		var v any
		if err := json.Unmarshal(e, &v); err != nil {
			return nil, fmt.Errorf("invalid MCP entry: %w", err)
		}
		decoded = append(decoded, v)
	}
	data, err := json.MarshalIndent(decoded, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func resolveSelfBinary(override string) (string, error) {
	p := strings.TrimSpace(override)
	if p == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("resolve executable path: %w", err)
		}
		p = exe
	} else {
		var err error
		p, err = expandHome(p)
		if err != nil {
			return "", err
		}
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved, nil
	}
	return filepath.Abs(p)
}

func isTempGoBuild(path string) bool {
	return strings.Contains(path, string(filepath.Separator)+"go-build") || strings.Contains(path, "/go-build")
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".proofpipe-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func pastTenseAction(action string) string {
	switch action {
	case "add":
		return "added"
	case "update":
		return "updated"
	default:
		return action
	}
}
