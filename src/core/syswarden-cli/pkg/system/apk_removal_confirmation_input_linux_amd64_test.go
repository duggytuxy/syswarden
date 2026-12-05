//go:build linux && amd64

package system

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalConfirmationSummaryBoundary(t *testing.T) {
	output, world, database, selected, warnings, hook := apkRemovalSummaryTestInputs("syswarden-base")
	prompt := bytes.TrimSuffix(output, []byte("Executing "+hook+" pre-commit\n"))
	got, err := observeAPKRemovalConfirmationSummary(prompt, world, database, selected, warnings)
	if err != nil || got.OutputSHA256 != apkTransitionDigest(prompt) || got.PackageName != selected.PackageName {
		t.Fatal("exact pre-confirmation summary refused", got, err)
	}
	for _, changed := range [][]byte{output, append(bytes.Clone(prompt), '\n'), bytes.TrimSuffix(prompt, []byte(" ")), append(bytes.Clone(prompt), 'Y')} {
		if _, err := observeAPKRemovalConfirmationSummary(changed, world, database, selected, warnings); err == nil {
			t.Fatal("foreign prompt boundary admitted")
		}
	}
	if _, err := observeAPKRemovalSummary(prompt, world, database, selected, warnings, hook); err == nil {
		t.Fatal("pre-confirmation output became first-hook evidence")
	}
}

func TestAPKRemovalConfirmationSelfWriterRefusesWrongFlags(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	if file, err := openAPKRemovalConfirmationSelfWriter(write); err == nil || file != nil {
		t.Fatal("write endpoint admitted as original read input")
	}
	if err := unix.SetNonblock(int(read.Fd()), true); err != nil {
		t.Fatal(err)
	}
	if file, err := openAPKRemovalConfirmationSelfWriter(read); err == nil || file != nil {
		t.Fatal("nonblocking input admitted to fgetc profile")
	}
}

func confirmationLossEnvironment(role string) []string {
	var result []string
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "SYSWARDEN_TEST_CONFIRMATION_LOSS=") {
			result = append(result, value)
		}
	}
	return append(result, "SYSWARDEN_TEST_CONFIRMATION_LOSS="+role)
}

func confirmationLossCommand(ctx context.Context, role string) (*exec.Cmd, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	command := exec.CommandContext(ctx, self, "-test.run=^TestAPKRemovalConfirmationLossHelper$", "-test.timeout=12s") // #nosec G204 -- Fixed inert helper in this exact test binary; it never invokes APK or host configuration.
	command.Env = confirmationLossEnvironment(role)
	return command, nil
}

func TestAPKRemovalConfirmationSelfWriterSurvivesOwnerDeath(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	command, err := confirmationLossCommand(ctx, "supervisor")
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("self-writer-owner-loss-verified\n")) {
		t.Fatalf("inert inherited FD0 owner-loss check failed: %v: %s", err, output)
	}
}

// Each role is a disposable unprivileged test process. Only the isolated
// supervisor becomes a subreaper, so no unrelated test child is adopted.
func TestAPKRemovalConfirmationLossHelper(t *testing.T) {
	role := os.Getenv("SYSWARDEN_TEST_CONFIRMATION_LOSS")
	if role == "" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var err error
	switch role {
	case "native":
		flags, flagErr := unix.FcntlInt(0, unix.F_GETFL, 0)
		if flagErr != nil || flags&unix.O_ACCMODE != unix.O_RDWR || flags&unix.O_NONBLOCK != 0 {
			t.Fatal("native fixture did not inherit exact blocking O_RDWR FD0", flags, flagErr)
		}
		fmt.Fprintln(os.Stdout, "ready")
		var value [1]byte
		_, err = io.ReadFull(os.Stdin, value[:])
		if err == nil && value[0] != 'n' {
			err = errors.New("native fixture received an unexpected explicit byte")
		}
	case "guardian":
		command, startErr := confirmationLossCommand(ctx, "native")
		if startErr != nil {
			t.Fatal(startErr)
		}
		command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(os.Stdout, "pid %d\n", command.Process.Pid)
		// This process is killed by its original parent after native readiness.
		// It never reads from input and never sends a confirmation byte.
		<-ctx.Done()
		err = ctx.Err()
	case "supervisor":
		err = runAPKConfirmationOwnerLossFixture(ctx)
	default:
		err = errors.New("unknown inert confirmation fixture role")
	}
	if err != nil {
		t.Fatal(err)
	}
}

func runAPKConfirmationOwnerLossFixture(ctx context.Context) (result error) {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return err
	}
	read, write, err := os.Pipe()
	if err != nil {
		return err
	}
	defer read.Close()
	defer write.Close()
	// This is our newly created source, before any observation or inheritance.
	// File.Fd makes the Go-created endpoint blocking for the fixed profile.
	_ = read.Fd()
	input, err := openAPKRemovalConfirmationSelfWriter(read)
	if err != nil {
		return err
	}
	defer input.Close()
	command, err := confirmationLossCommand(ctx, "guardian")
	if err != nil {
		return err
	}
	command.Stdin = input
	// An isolated original process group lets even a partial readiness failure
	// kill and reap every inert descendant before this subreaper exits.
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	output, outputWrite, err := os.Pipe()
	if err != nil {
		return err
	}
	defer output.Close()
	defer outputWrite.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := output.SetReadDeadline(deadline); err != nil {
			return err
		}
	}
	command.Stdout = outputWrite
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		return err
	}
	waited := false
	defer func() {
		if result != nil {
			// The original group belongs solely to this disposable fixture.
			_ = unix.Kill(-command.Process.Pid, unix.SIGKILL)
		}
		if !waited {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
		if result != nil {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				var status unix.WaitStatus
				got, err := unix.Wait4(-command.Process.Pid, &status, unix.WNOHANG, nil)
				if errors.Is(err, unix.ECHILD) {
					return
				}
				if err != nil {
					result = errors.Join(result, err)
					return
				}
				if got == 0 {
					time.Sleep(time.Millisecond)
				}
			}
			result = errors.Join(result, errors.New("inert confirmation fixture retained descendant cleanup debt"))
		}
	}()
	if err := outputWrite.Close(); err != nil {
		return err
	}
	reader := bufio.NewReader(output)
	pid, ready := 0, false
	for i := 0; i < 2; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "ready\n" {
			ready = true
		} else if strings.HasPrefix(line, "pid ") {
			pid, err = strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(line, "pid "), "\n"))
			if err != nil {
				return err
			}
		} else {
			return errors.New("inert guardian returned an unexpected readiness record")
		}
	}
	if !ready || pid <= 1 {
		return errors.New("inert native readiness was incomplete")
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	nativeWaited := false
	defer func() {
		if !waited {
			_ = command.Process.Kill()
			_ = command.Wait()
			waited = true
		}
		if !nativeWaited {
			_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
			var status unix.WaitStatus
			_, _ = unix.Wait4(pid, &status, 0, nil)
		}
	}()
	if err := errors.Join(read.Close(), write.Close(), input.Close(), command.Process.Kill()); err != nil {
		return err
	}
	// Process death closes the guardian's last outside writer. The native
	// stdin itself must keep the pipe non-EOF without a separate inherited FD.
	waitErr := command.Wait()
	waited = true
	var exit *exec.ExitError
	if !errors.As(waitErr, &exit) || !exit.Sys().(syscall.WaitStatus).Signaled() || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		return errors.New("inert guardian was not killed through its original process handle")
	}
	entry, err := apkRemovalPollFD(fd, unix.POLLIN)
	if err != nil {
		return err
	}
	poll := []unix.PollFd{entry}
	count, err := unix.Poll(poll, 100)
	if err != nil || count != 0 {
		return errors.Join(errors.New("inert native observed EOF after original guardian loss"), err)
	}
	writer, err := os.OpenFile(fmt.Sprintf("/proc/%d/fd/0", pid), os.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0) // #nosec G304 -- Actual original child pidfd remains live; inert test-only explicit input.
	if err != nil {
		return err
	}
	_, writeErr := writer.Write([]byte{'n'})
	if err := errors.Join(writeErr, writer.Close()); err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var status unix.WaitStatus
		got, err := unix.Wait4(pid, &status, unix.WNOHANG, nil)
		if err != nil {
			return err
		}
		if got == pid {
			nativeWaited = true
			if !status.Exited() || status.ExitStatus() != 0 {
				return errors.New("inert native did not finish on the explicit input byte")
			}
			fmt.Fprintln(os.Stdout, "self-writer-owner-loss-verified")
			return nil
		}
		time.Sleep(time.Millisecond)
	}
}
