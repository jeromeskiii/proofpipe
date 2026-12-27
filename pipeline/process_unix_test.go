//go:build unix

package pipeline

import (
	"context"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestDownSkipsReusedPIDFingerprint(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}()

	envDir := t.TempDir()
	writeEnvFile(t, envDir, map[string]any{
		"name":     "pid-safety",
		"base_url": "http://127.0.0.1:9",
	})
	env, err := LoadEnvironment(envDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.writeState(EnvState{Status: "up", PID: cmd.Process.Pid, PIDFingerprint: "stale-fingerprint"}); err != nil {
		t.Fatal(err)
	}
	if err := env.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		t.Fatal("sleep was killed despite stale PID fingerprint")
	default:
	}
	if err := syscall.Kill(cmd.Process.Pid, 0); err != nil {
		t.Fatalf("sleep should still be alive: %v", err)
	}
}
