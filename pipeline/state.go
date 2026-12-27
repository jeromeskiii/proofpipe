package pipeline

import (
	"context"
	"errors"
	"os"
	"os/exec"
)

// StateResult holds the output of a server-side state probe command.
type StateResult struct {
	Output string
	Err    error
}

// StateRunner executes a shell command for server-side state assertions.
// Non-zero exit codes are treated as normal output (for example, grep with no
// match); only start/cancellation failures are returned as errors.
type StateRunner func(ctx context.Context, command string) (string, error)

func runStateCommand(ctx context.Context, runner StateRunner, command string) StateResult {
	if runner == nil {
		runner = func(ctx context.Context, command string) (string, error) {
			cmd := exec.CommandContext(ctx, "sh", "-c", command)
			out, err := cmd.CombinedOutput()
			var ee *exec.ExitError
			if err != nil && !errors.As(err, &ee) {
				return string(out), err
			}
			return string(out), nil
		}
	}
	out, err := runner(ctx, command)
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return StateResult{Output: out}
		}
		return StateResult{Output: out, Err: err}
	}
	return StateResult{Output: out}
}

func shellStateRunner(dir string, extraEnv []string) StateRunner {
	return func(ctx context.Context, command string) (string, error) {
		cmd := exec.CommandContext(ctx, "sh", "-c", command)
		if dir != "" {
			cmd.Dir = dir
		}
		cmd.Env = append(os.Environ(), extraEnv...)
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if err != nil && !errors.As(err, &ee) {
			return string(out), err
		}
		return string(out), nil
	}
}
