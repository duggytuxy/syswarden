//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKKeeperInterruptedPollUsesFreshOriginalObservation(t *testing.T) {
	const terminal = unix.POLLIN | unix.POLLHUP
	for _, tc := range []struct {
		name    string
		count   int
		events  int16
		reaped  bool
		invalid bool
	}{
		{"live", 0, 0, false, false},
		{"zombie", 1, unix.POLLIN, false, false},
		{"reaped", 1, terminal, true, false},
		{"missing-readiness", 1, unix.POLLHUP, false, true},
		{"invalid", 1, terminal | unix.POLLNVAL, false, true},
		{"error", 1, terminal | unix.POLLERR, false, true},
		{"extra-event", 1, terminal | unix.POLLPRI, false, true},
		{"wrong-count", 0, terminal, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got, err := pollAPKKeeperReaped(t.Context(), 42, func(set []unix.PollFd, timeout int) (int, error) {
				calls++
				if len(set) != 1 || timeout != 0 || set[0] != (unix.PollFd{Fd: 42, Events: unix.POLLIN}) {
					t.Fatal("lost original descriptor or retained a stale observation")
				}
				if calls < 3 {
					set[0].Revents = terminal
					return -1, unix.EINTR
				}
				set[0].Revents = tc.events
				return tc.count, nil
			})
			if calls != 3 || got != tc.reaped || (err != nil) != tc.invalid {
				t.Fatalf("calls=%d reaped=%t error=%v", calls, got, err)
			}
		})
	}
}

func TestAPKKeeperInterruptedPollRetainsLiveProcess(t *testing.T) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	entry, err := apkRemovalPollFD(fd, unix.POLLIN)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	reaped, err := pollAPKKeeperReaped(t.Context(), entry.Fd, func(set []unix.PollFd, timeout int) (int, error) {
		calls++
		if calls == 1 {
			set[0].Revents = unix.POLLIN | unix.POLLHUP
			return -1, unix.EINTR
		}
		return unix.Poll(set, timeout)
	})
	if calls < 2 || err != nil || reaped {
		t.Fatalf("live pidfd changed state after interruption: calls=%d reaped=%t error=%v", calls, reaped, err)
	}
}

func TestAPKKeeperInterruptedWaitNeverRepeatsSuccess(t *testing.T) {
	for _, code := range []int32{0, apkRemovalChildExited, apkRemovalChildKilled, apkRemovalChildDumped} {
		calls := 0
		info, err := waitAPKKeeperAdoptedExit(t.Context(), 53, func(kind, fd int, result *unix.Siginfo, flags int, usage *unix.Rusage) error {
			calls++
			if kind != unix.P_PIDFD || fd != 53 || flags != unix.WEXITED|unix.WNOHANG || usage != nil ||
				result.Signo != 0 || result.Code != 0 {
				t.Fatal("changed wait scope or reused interrupted output")
			}
			if calls == 1 {
				result.Signo, result.Code = int32(unix.SIGCHLD), apkRemovalChildExited
				return unix.EINTR
			}
			if code != 0 {
				result.Signo, result.Code = int32(unix.SIGCHLD), code
			}
			return nil
		})
		if err != nil || calls != 2 || info.Code != code || (info.Signo == 0) != (code == 0) {
			t.Fatalf("wrong or repeated wait: calls=%d code=%d error=%v", calls, info.Code, err)
		}
	}
}

func TestAPKKeeperObservationFailureIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
		cancel  bool
		calls   int
	}{
		{"persistent", unix.EINTR, false, 8},
		{"cancelled", unix.EINTR, true, 1},
		{"closed", unix.EBADF, false, 1},
		{"no-child", unix.ECHILD, false, 1},
		{"compound", errors.Join(unix.EINTR, unix.EIO), false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, method := range []string{"poll", "wait"} {
				ctx, cancel := context.WithCancel(t.Context())
				calls := 0
				fail := func() error {
					calls++
					if calls > tc.calls {
						t.Fatal("observation exceeded retry bound")
					}
					if tc.cancel {
						cancel()
					}
					return tc.failure
				}
				var err error
				if method == "poll" {
					var reaped bool
					reaped, err = pollAPKKeeperReaped(ctx, 64, func(set []unix.PollFd, _ int) (int, error) {
						set[0].Revents = unix.POLLIN | unix.POLLHUP
						return -1, fail()
					})
					if reaped {
						t.Fatal("accepted interrupted readiness")
					}
				} else {
					var info unix.Siginfo
					info, err = waitAPKKeeperAdoptedExit(ctx, 64, func(_, _ int, result *unix.Siginfo, _ int, _ *unix.Rusage) error {
						result.Signo = int32(unix.SIGCHLD)
						return fail()
					})
					if info.Signo != 0 {
						t.Fatal("accepted interrupted wait data")
					}
				}
				cancel()
				want := tc.failure
				if tc.cancel {
					want = context.Canceled
				}
				if calls != tc.calls || err != want {
					t.Fatalf("%s: calls=%d error=%v", method, calls, err)
				}
			}
		})
	}
}

func TestAPKKeeperObservationRejectsCancelledCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	handle := os.NewFile(uintptr(fd), "original-process")
	defer handle.Close()
	if reaped, err := apkRemovalOriginalProcessReaped(ctx, handle); reaped || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled caller received an original process observation", err)
	}
	if reaped, err := apkRemovalOriginalProcessReaped(t.Context(), handle); reaped || err != nil {
		t.Fatal("cancellation lost original handle custody", err)
	}
}

func TestAPKKeeperExitOnlyObservationAfterInterruption(t *testing.T) {
	for _, want := range []int16{0, unix.POLLIN, unix.POLLHUP, unix.POLLIN | unix.POLLHUP} {
		calls := 0
		got, err := pollAPKKeeperExit(t.Context(), 41, func(fds []unix.PollFd, timeout int) (int, error) {
			calls++
			if timeout != 0 || len(fds) != 1 || fds[0] != (unix.PollFd{Fd: 41, Events: unix.POLLIN}) {
				t.Fatal("unexpected lock-owner observation")
			}
			if calls == 1 {
				fds[0].Revents = unix.POLLERR
				return -1, unix.EINTR
			}
			if want == 0 {
				return 0, nil
			}
			fds[0].Revents = want
			return 1, nil
		})
		if err != nil || got != want || calls != 2 {
			t.Fatalf("exit-only flags=%d, want %d after interruption, error=%v", got, want, err)
		}
	}
}
