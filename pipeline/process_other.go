//go:build !unix

package pipeline

import (
	"os"
	"os/exec"
	"time"
)

func configureProcessGroup(cmd *exec.Cmd) {}

func processFingerprint(pid int) string { return "" }

func terminateProcessGroup(pid int) {
	if pid <= 0 {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
	time.Sleep(100 * time.Millisecond)
}
