//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestQualificationProcessRetainsLeaderUntilLastSignal(t *testing.T) {
	command := exec.Command("/bin/sh", "-c", "exit 23")
	var signals []syscall.Signal
	err := runQualificationProcessGroupWith(t.Context(), command, func(pid int, signal syscall.Signal) error {
		var info unix.Siginfo
		if err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil); err != nil || info.Signo == 0 || command.ProcessState != nil {
			t.Errorf("group signal after leader custody ended: info=%+v state=%v error=%v", info, command.ProcessState, err)
			return errors.New("test refused a group signal without retained leader")
		}
		signals = append(signals, signal)
		return signalQualificationProcessGroup(pid, signal)
	})
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 23 {
		t.Fatalf("exact child exit status was lost: %v", err)
	}
	if len(signals) != 1 || signals[0] != syscall.SIGKILL {
		t.Fatalf("final retained-leader cleanup signals = %v", signals)
	}
	var info unix.Siginfo
	if err := unix.Waitid(unix.P_PID, command.Process.Pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil); !errors.Is(err, syscall.ECHILD) {
		t.Fatalf("runner did not reap its original child: %v", err)
	}
}

func TestQualificationProcessPreservesSeparateAndSharedOutput(t *testing.T) {
	t.Run("separate", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		command := exec.Command("/bin/sh", "-c", "printf output; printf diagnostic >&2")
		command.Stdout, command.Stderr = &stdout, &stderr
		if err := runQualificationProcessGroup(t.Context(), command); err != nil {
			t.Fatal(err)
		}
		if stdout.String() != "output" || stderr.String() != "diagnostic" {
			t.Fatalf("separate outputs = %q, %q", stdout.String(), stderr.String())
		}
	})
	t.Run("shared", func(t *testing.T) {
		var combined bytes.Buffer
		command := exec.Command("/bin/sh", "-c", "i=0; while [ $i -lt 1000 ]; do printf o; printf e >&2; i=$((i+1)); done")
		command.Stdout, command.Stderr = &combined, &combined
		if err := runQualificationProcessGroup(t.Context(), command); err != nil {
			t.Fatal(err)
		}
		if len(combined.Bytes()) != 2000 || bytes.Count(combined.Bytes(), []byte("o")) != 1000 || bytes.Count(combined.Bytes(), []byte("e")) != 1000 {
			t.Fatalf("shared output was corrupted: length=%d", combined.Len())
		}
	})
	t.Run("bounded", func(t *testing.T) {
		output := qualificationBoundedBuffer{limit: 4}
		command := exec.Command("/bin/sh", "-c", "printf 123456")
		command.Stdout = &output
		if err := runQualificationProcessGroup(t.Context(), command); err != nil {
			t.Fatal(err)
		}
		if string(output.Bytes()) != "1234" || !output.overflow {
			t.Fatalf("bounded output = %q overflow=%t", output.Bytes(), output.overflow)
		}
	})
}

func TestQualificationProcessCancellationRetainsLeaderThroughEscalation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	command := exec.Command("/bin/sh", "-c", "trap '' TERM; exec sleep 60")
	var signals []syscall.Signal
	err := runQualificationProcessGroupWith(ctx, command, func(pid int, signal syscall.Signal) error {
		var info unix.Siginfo
		if err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil); err != nil || command.ProcessState != nil {
			t.Errorf("cancellation signaled without child custody: state=%v error=%v", command.ProcessState, err)
			return errors.New("test refused a group signal without retained leader")
		}
		signals = append(signals, signal)
		return signalQualificationProcessGroup(pid, signal)
	})
	if !errors.Is(err, context.DeadlineExceeded) || command.ProcessState == nil {
		t.Fatalf("cancel result did not retain the reason and reap the child: %v", err)
	}
	if len(signals) != 2 || signals[0] != syscall.SIGTERM || signals[1] != syscall.SIGKILL {
		t.Fatalf("retained cancellation escalation = %v", signals)
	}
}

func TestQualificationProcessKeepsFileDescriptorsDirect(t *testing.T) {
	input, err := os.CreateTemp(t.TempDir(), "input")
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	if _, err := input.WriteString("descriptor input\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := input.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	output, err := os.CreateTemp(t.TempDir(), "output")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	command := exec.Command("/bin/cat")
	command.Stdin, command.Stdout, command.Stderr = input, output, output
	if err := runQualificationProcessGroup(t.Context(), command); err != nil {
		t.Fatal(err)
	}
	if command.Stdout != output || command.Stderr != output || command.Stdin != input {
		t.Fatal("real file descriptors were replaced by copy workers")
	}
	data, err := os.ReadFile(output.Name())
	if err != nil || string(data) != "descriptor input\n" {
		t.Fatalf("file output = %q, %v", data, err)
	}
}

func TestQualificationProcessRejectsUnsupportedIOBeforeStart(t *testing.T) {
	for _, test := range []struct {
		name   string
		stdin  io.Reader
		stdout io.Writer
	}{
		{name: "arbitrary-reader", stdin: strings.NewReader("input")},
		{name: "non-file-section", stdin: io.NewSectionReader(strings.NewReader("input"), 0, 5)},
		{name: "arbitrary-writer", stdout: io.Discard},
	} {
		t.Run(test.name, func(t *testing.T) {
			command := exec.Command("/bin/true")
			command.Stdin, command.Stdout = test.stdin, test.stdout
			if err := runQualificationProcessGroup(t.Context(), command); err == nil || command.Process != nil {
				t.Fatalf("unsupported I/O reached child start: process=%v error=%v", command.Process, err)
			}
		})
	}
}

func TestQualificationProcessJoinsInternalPayloadPipeOnFailure(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name := "reader-rejection"
		if canceled {
			name = "canceled-blocked-writer"
		}
		t.Run(name, func(t *testing.T) {
			reader, writer := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			rejected := errors.New("test payload parser rejected the stream")
			ctx := t.Context()
			if canceled {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			} else {
				_ = reader.CloseWithError(rejected)
			}
			command := exec.Command("/bin/sh", "-c", "printf payload")
			command.Stdout = writer
			started := time.Now()
			err := runQualificationProcessGroup(ctx, command)
			want := rejected
			if canceled {
				want = context.DeadlineExceeded
			}
			if !errors.Is(err, want) || time.Since(started) > 3*time.Second {
				t.Fatalf("payload copy did not finish with its abort reason: %v", err)
			}
			if command.ProcessState == nil {
				t.Fatal("payload child was not reaped")
			}
		})
	}
}

func TestQualificationProcessStreamsFiniteSectionIntoCPIOParser(t *testing.T) {
	payload := []byte("authenticated qualification executable")
	archive := qualificationCPIOFixture(t, []qualificationCPIOFixtureEntry{{
		name: qualificationPackageCLIPath, payload: payload, mode: 0100750, nlink: 1,
	}})
	for _, malformed := range []bool{false, true} {
		name := "valid"
		data := archive
		if malformed {
			name = "parser-rejection"
			data = bytes.Repeat([]byte("bad cpio header"), 10000)
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "package")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			file, err := os.Open(path) // #nosec G304 -- Read only the test-created private CPIO archive as input to the supervised parser fixture.
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			digest, err := qualificationRPMPayloadCLISHA256With(ctx, file, func(ctx context.Context, file *os.File, output io.Writer) error {
				command := exec.Command("/bin/cat")
				command.Stdin = io.NewSectionReader(file, 0, int64(len(data)))
				command.Stdout = output
				return runQualificationProcessGroup(ctx, command)
			})
			if malformed {
				if err == nil || errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("early parser rejection did not close its producer: %v", err)
				}
				return
			}
			want := sha256.Sum256(payload)
			if err != nil || digest != hex.EncodeToString(want[:]) {
				t.Fatalf("finite section CPIO stream = %q, %v", digest, err)
			}
		})
	}
}

func TestQualificationProcessBoundsInheritedOutputAfterLeaderExit(t *testing.T) {
	command := exec.Command("/bin/sh", "-c", "sleep 60 & printf leader-exited")
	var output bytes.Buffer
	command.Stdout = &output
	started := time.Now()
	err := runQualificationProcessGroup(t.Context(), command)
	if err == nil || !strings.Contains(err.Error(), "left a live descendant process") || time.Since(started) > 4*time.Second {
		t.Fatalf("inherited output descendant result = %v", err)
	}
	if output.String() != "leader-exited" || command.ProcessState == nil {
		t.Fatalf("output or reaping was lost: %q, %v", output.String(), command.ProcessState)
	}
}

func qualificationProcessQueryResultFixture(t *testing.T, output string, descendant bool) ([]byte, error) {
	t.Helper()
	script := "printf '%s' \"$1\"; exit 1"
	if descendant {
		// Closed output descriptors must not disguise the surviving child.
		script = "sleep 60 >/dev/null 2>&1 & " + script
	}
	command := exec.Command("/bin/sh", "-c", script, "query-fixture", output) // #nosec G204 -- The shell program is selected from two fixed literals; fixture output is passed as a quoted positional argument, never shell code.
	stdout := qualificationBoundedBuffer{limit: maximumQualificationQueryOutputBytes}
	stderr := qualificationBoundedBuffer{limit: 4 << 10}
	command.Stdout, command.Stderr = &stdout, &stderr
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := runQualificationProcessGroup(ctx, command)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("fixture lost its actual child exit one: %v", err)
	}
	if descendant && !strings.Contains(err.Error(), "left a live descendant process") {
		t.Fatalf("fixture did not exercise the combined supervision failure: %v", err)
	}
	// This is the result path called by runQualificationCommandOutput. No
	// package manager binary or system path is replaced by the fixture.
	return qualificationCommandOutputResult(ctx, &stdout, &stderr, err)
}

func TestQualificationProcessQueryFailureCannotAuthorizePackageState(t *testing.T) {
	for _, descendant := range []bool{false, true} {
		name := "pure-exit-one"
		if descendant {
			name = "descendant-and-exit-one"
		}
		t.Run(name, func(t *testing.T) {
			t.Run("conffile-verification", func(t *testing.T) {
				output, queryErr := qualificationProcessQueryResultFixture(t, "S.5...... c /etc/syswarden/example.conf\n", descendant)
				err := validateQualificationPackageVerificationResult(output, queryErr)
				if (err != nil) != descendant {
					t.Fatalf("conffile acceptance disregarded supervision: descendant=%t error=%v", descendant, err)
				}
			})
			for _, manager := range []string{"rpm", "apk"} {
				t.Run(manager+"-registration-absence", func(t *testing.T) {
					executor := firewallManagerExecutor{output: func(_ string, arguments ...string) ([]byte, error) {
						packageName := arguments[len(arguments)-1]
						output, err := qualificationProcessQueryResultFixture(t, nativeProductPackageAbsentOutput(manager, packageName), descendant)
						if descendant {
							if code, known := firewallRemovalExitCode(err); known {
								t.Errorf("supervision failure exposed native exit authority: %d", code)
							}
						}
						return output, err
					}}
					registrations, err := queryNativeProductRegistrations(executor, "fixture-query-path", manager, false)
					if (err != nil) != descendant || len(registrations) != 0 {
						t.Fatalf("registration absence disregarded supervision: descendant=%t registrations=%v error=%v", descendant, registrations, err)
					}
				})
			}
		})
	}
}

func TestQualificationProcessQueryCopyFailureKeepsDiagnosticIdentity(t *testing.T) {
	command := exec.Command("/bin/sh", "-c", "exit 1")
	exitErr := runQualificationProcessGroup(t.Context(), command)
	if _, pure := exitErr.(*exec.ExitError); !pure {
		t.Fatalf("successful supervision did not preserve the pure exit error: %v", exitErr)
	}
	copyFailure := errors.New("test bounded query copy failure")
	stdout := qualificationBoundedBuffer{limit: 1024}
	stderr := qualificationBoundedBuffer{limit: 1024}
	_, err := qualificationCommandOutputResult(t.Context(), &stdout, &stderr, errors.Join(copyFailure, exitErr))
	if !errors.Is(err, copyFailure) {
		t.Fatalf("copy failure diagnostic identity was lost: %v", err)
	}
	if code, known := firewallRemovalExitCode(err); known {
		t.Fatalf("copy failure exposed native exit authority: %d", code)
	}
}
