//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestNativeRPMQueryHelperFailureChild(t *testing.T) {
	mode := os.Getenv("SYSWARDEN_PRIVATE_RPM_FAILURE_CHILD")
	if mode == "" {
		return
	}
	switch mode {
	case "exit":
		_, _ = os.Stderr.WriteString("private-helper-diagnostic\n")
		os.Exit(7)
	case "stderr":
		_, _ = os.Stderr.WriteString("private-helper-diagnostic\n")
		os.Exit(0)
	case "overflow":
		_, _ = os.Stderr.Write(bytes.Repeat([]byte{'x'}, (64<<10)+1))
		os.Exit(0)
	case "success":
		_, _ = os.Stdout.WriteString("exact-helper-output\n")
		os.Exit(0)
	default:
		os.Exit(99)
	}
}

func TestNativeRPMQueryHelperFailureOutcomes(t *testing.T) {
	for _, mode := range []string{"exit", "stderr", "overflow", "success"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			command := exec.Command("/proc/self/exe", "-test.run=^TestNativeRPMQueryHelperFailureChild$")
			command.Env = []string{"SYSWARDEN_PRIVATE_RPM_FAILURE_CHILD=" + mode}
			wire, err := runNativeRPMQueryHelper(ctx, command)
			if mode == "success" {
				if err != nil || string(wire) != "exact-helper-output\n" {
					t.Fatal("successful helper output changed", err)
				}
				return
			}
			var failure *nativeRPMQueryHelperFailure
			if !errors.As(err, &failure) || wire != nil {
				t.Fatal("failed helper produced accepted output or lost typed diagnosis", err)
			}
			if len(failure.Stderr) > 64<<10 || strings.Contains(err.Error(), "private-helper-diagnostic") {
				t.Fatal("diagnostics exceeded the private bound or escaped into public error text")
			}
			if mode == "overflow" {
				if !failure.StderrOverflow {
					t.Fatal("overflow did not remain an explicit failed observation")
				}
				return
			}
			if string(failure.Stderr) != "private-helper-diagnostic\n" || failure.StdoutOverflow || failure.StderrOverflow {
				t.Fatal("bounded private diagnostic bytes changed")
			}
			if mode == "exit" {
				var exit *exec.ExitError
				if failure.Stage != "helper-process" || failure.ExitCode != 7 || errors.As(err, &exit) || err.Error() != "exit status 7" {
					t.Fatal("raw process diagnosis was lost or exposed exit authority", err)
				}
			} else if failure.Stage != "helper-output" || failure.ExitCode != 0 || err.Error() != "native confined query emitted incomplete or unexpected output" {
				t.Fatal("unexpected stderr stopped refusing the helper result", err)
			}
		})
	}
}
