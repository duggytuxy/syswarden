//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const rpmGuardWaitMode = "SYSWARDEN_TEST_RPM_GUARD_WAIT"

func rpmGuardWaitCommand(t *testing.T, mode string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(self, "-test.run=^TestNativeRPMGuardWaitHelper$", "-test.timeout=12s") // #nosec G204 -- This test executable and fixed helper entry only; mode is passed as environment data.
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, rpmGuardWaitMode+"=") {
			command.Env = append(command.Env, item)
		}
	}
	command.Env = append(command.Env, rpmGuardWaitMode+"="+mode)
	return command
}

func TestNativeRPMGuardWaitHelper(t *testing.T) {
	mode := os.Getenv(rpmGuardWaitMode)
	if mode == "" {
		return
	}
	if strings.HasPrefix(mode, "scenario:") {
		// Adoption applies only to this disposable helper, never the main suite.
		if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
			t.Fatal(err)
		}
		defer rpmGuardReapAdoptedChildren(t)
		rpmGuardWaitScenario(t, strings.TrimPrefix(mode, "scenario:"))
		return
	}
	switch mode {
	case "ordinary":
		_, _ = fmt.Fprint(os.Stdout, "guard-complete\n")
		os.Exit(0)
	case "exit-error":
		os.Exit(7)
	case "scriptlet-zero", "scriptlet-nonzero":
		_, _ = os.Stderr.WriteString("warning: %post(example-1.0-1.x86_64) scriptlet failed, exit status 1\n")
		if mode == "scriptlet-nonzero" {
			os.Exit(7)
		}
		os.Exit(0)
	case "overflow":
		_, _ = fmt.Fprint(os.Stdout, strings.Repeat("x", 1024))
		os.Exit(0)
	case "descendant":
		child := rpmGuardWaitCommand(t, "sleep")
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		// Keep the same process group and inherited diagnostics deliberately.
		os.Exit(0)
	case "sleep":
		timer := time.NewTimer(30 * time.Second)
		defer timer.Stop()
		<-timer.C
	default:
		t.Fatal("unknown guard wait fixture mode")
	}
}

func rpmGuardWaitScenario(t *testing.T, kind string) {
	t.Helper()
	mode := kind
	if kind == "canceled" || kind == "deadline" || kind == "unbounded" || kind == "unauthorized" {
		mode = "sleep"
	}
	command := rpmGuardWaitCommand(t, mode)
	g := &nativeRPMGuardProcess{command: command, authorized: kind != "unauthorized"}
	g.output.limit = 128
	capture, err := prepareAPKNativeOutput(command, &g.output)
	if err != nil {
		t.Fatal(err)
	}
	g.capture = capture
	// Keep diagnostic closure and child reap on every fixture failure as well.
	defer func() {
		if !g.closed {
			_ = g.Close(context.Background(), errors.New("guard wait fixture aborted"))
		}
	}()
	g.releaseCreator, err = startNativeRPMGuardChild(command)
	if err != nil {
		t.Fatal(err)
	}
	if err := capture.write.Close(); err != nil {
		t.Fatal(err)
	}
	limit := 5 * time.Second
	if kind == "deadline" {
		limit = 150 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	g.join = retainNativeHookCancellation(ctx, func() { _ = stopAPKNativeChild(command.Process.Pid) })
	if kind == "canceled" {
		cancel()
	}
	waitContext := ctx
	if kind == "unbounded" {
		waitContext = context.Background()
	}
	before := time.Now()
	exit, err := g.Wait(waitContext)
	if time.Since(before) > qualificationCommandTerminationGrace+2*time.Second {
		t.Fatal("guard termination exceeded its bounded drain", err)
	}
	if kind == "ordinary" {
		if err != nil || exit != 0 || string(g.output.Bytes()) != "guard-complete\n" {
			t.Fatal("ordinary guard completion failed", exit, err, string(g.output.Bytes()))
		}
	} else if err == nil {
		t.Fatal("guard failure or missing authority became successful termination", kind, exit)
	}
	if (kind == "exit-error" || kind == "scriptlet-nonzero") && exit != 7 {
		t.Fatal("native exit status was lost", exit, err)
	}
	if strings.HasPrefix(kind, "scriptlet-") {
		if !strings.Contains(err.Error(), "RPM reported a failed scriptlet") || !strings.Contains(string(g.output.Bytes()), "exit status 1") {
			t.Fatal("native failure diagnostics were lost", exit, err)
		}
		if kind == "scriptlet-zero" && exit != 0 {
			t.Fatal("native zero exit status was lost", exit, err)
		}
	}
	if kind == "canceled" && !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was lost", err)
	}
	if kind == "deadline" && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("deadline was lost", err)
	}
	if kind == "overflow" && !g.output.overflow {
		t.Fatal("fixture did not exceed its output bound")
	}
	if !g.closed || !g.captureDrained || g.command != nil || g.releaseCreator != nil || g.join != nil || command.ProcessState == nil {
		t.Fatal("guard retained a process or asynchronous owner")
	}
	var status unix.Siginfo
	if err := unix.Waitid(unix.P_PID, command.Process.Pid, &status, unix.WEXITED|unix.WNOWAIT|unix.WNOHANG, nil); !errors.Is(err, unix.ECHILD) {
		t.Fatal("direct child was not reaped", err)
	}
	if exit, err := g.Wait(ctx); err == nil || exit != -1 {
		t.Fatal("completed guard was reused", exit, err)
	}
	if err := g.Close(ctx, nil); err != nil {
		t.Fatal("resource close was not idempotent", err)
	}
}

func TestNativeRPMGuardWaitPreservesFailureAndClosesOwnedProcesses(t *testing.T) {
	for _, kind := range []string{"ordinary", "exit-error", "scriptlet-zero", "scriptlet-nonzero", "canceled", "deadline", "unbounded", "unauthorized", "overflow", "descendant"} {
		t.Run(kind, func(t *testing.T) {
			command := rpmGuardWaitCommand(t, "scenario:"+kind)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			g := &nativeRPMGuardProcess{command: command, authorized: true}
			g.output.limit = 65536
			var err error
			g.capture, err = prepareAPKNativeOutput(command, &g.output)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if !g.closed {
					_ = g.Close(context.Background(), errors.New("guard wait harness aborted"))
				}
			}()
			g.releaseCreator, err = startNativeRPMGuardChild(command)
			if err != nil {
				t.Fatal(err)
			}
			g.join = retainNativeHookCancellation(ctx, func() { _ = stopAPKNativeChild(command.Process.Pid) })
			if err := g.capture.write.Close(); err != nil {
				t.Fatal(err)
			}
			if exit, err := g.Wait(ctx); err != nil || exit != 0 {
				t.Fatalf("guard wait scenario failed: exit=%d error=%v\n%s", exit, err, g.output.Bytes())
			}
		})
	}
}

func TestRPMGuardIdentifiesNativeScriptletDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		log    string
		failed bool
	}{
		{"Error in POSTUN scriptlet in rpm package example\nComplete!\n", true},
		{"warning: %transfiletriggerin(example.x86_64) scriptlet failed, signal 9", true},
		{"Running scriptlet: example.x86_64\nComplete!\n", false},
		{"%post(example)\nscriptlet failed", false},
		{"%post(example) scriptlet failed_count=0", false},
	} {
		if got := rpmGuardScriptletFailure.MatchString(tc.log); got != tc.failed {
			t.Errorf("log %q matched %t, want %t", tc.log, got, tc.failed)
		}
	}
}

func TestNativeRPMGuardWaitRefusesMissingSession(t *testing.T) {
	var g *nativeRPMGuardProcess
	if _, err := g.Wait(nil); err == nil { //nolint:staticcheck // SA1012: The missing caller context must be refused.
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := g.Wait(ctx); err == nil {
		t.Fatal("nil session admitted")
	}
}
