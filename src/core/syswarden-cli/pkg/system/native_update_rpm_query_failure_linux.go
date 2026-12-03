//go:build linux

package system

import (
	"context"
	"errors"
	"os/exec"
)

// nativeRPMQueryHelperFailure retains bounded private diagnostics. Its stage
// describes only the process boundary, never a native signature decision.
type nativeRPMQueryHelperFailure struct {
	Stage          string
	ExitCode       int
	Stderr         []byte
	StdoutOverflow bool
	StderrOverflow bool
	cause          error
}

func (e *nativeRPMQueryHelperFailure) Error() string { return e.cause.Error() }

// Keep cancellation matching while hiding nested process-exit authority.
// ExitCode is diagnostic data, not an accepted native verifier decision.
func (e *nativeRPMQueryHelperFailure) Is(target error) bool {
	return errors.Is(e.cause, target)
}

func runNativeRPMQueryHelper(ctx context.Context, command *exec.Cmd) ([]byte, error) {
	stdout := qualificationBoundedBuffer{limit: 16 << 20}
	stderr := qualificationBoundedBuffer{limit: 64 << 10}
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := runQualificationProcessGroup(ctx, command)
	stage := "helper-process"
	if err == nil {
		if !stdout.overflow && !stderr.overflow && len(stderr.Bytes()) == 0 {
			return stdout.Bytes(), nil
		}
		stage = "helper-output"
		err = errors.New("native confined query emitted incomplete or unexpected output")
	}
	exitCode := -1
	if command.ProcessState != nil {
		exitCode = command.ProcessState.ExitCode()
	}
	return nil, &nativeRPMQueryHelperFailure{
		Stage: stage, ExitCode: exitCode, cause: err,
		Stderr: stderr.Bytes(), StdoutOverflow: stdout.overflow,
		StderrOverflow: stderr.overflow,
	}
}
