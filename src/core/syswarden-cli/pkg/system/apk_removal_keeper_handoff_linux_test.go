//go:build linux

package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type apkKeeperHandoffTestPacket struct {
	Kind   string
	Packet apkRemovalKeeperReady
}

func TestAPKRemovalKeeperHandoffSenderHelper(t *testing.T) {
	if os.Getenv("SYSWARDEN_TEST_KEEPER_PACKET") != "inert-v1" {
		return
	}
	socket := os.NewFile(3, "inert-packet-sender")
	defer socket.Close()
	request := os.NewFile(4, "inert-packet-request")
	defer request.Close()
	var value apkKeeperHandoffTestPacket
	if err := json.NewDecoder(io.LimitReader(request, 16384)).Decode(&value); err != nil {
		t.Fatal(err)
	}
	raw, err := apkExecutionJSON(value.Packet)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	rights := []int{fd, fd, fd}
	switch value.Kind {
	case "unknown-field":
		raw = bytes.Replace(raw, []byte("{"), []byte("{\"unexpected\":true,"), 1)
	case "trailing-record":
		raw = append(raw, []byte("{}\n")...)
	case "truncated-packet":
		raw = bytes.Repeat([]byte("x"), 8193)
	case "truncated-rights":
		rights = []int{fd, fd, fd, fd, fd, fd, fd, fd, fd, fd, fd, fd, fd, fd, fd, fd}
	case "missing-handle":
		rights = rights[:2]
	case "extra-handle":
		rights = append(rights, fd)
	case "no-handles":
		rights = nil
	}
	var control []byte
	if len(rights) > 0 {
		control = unix.UnixRights(rights...)
	}
	if _, err = unix.SendmsgN(int(socket.Fd()), raw, control, nil, unix.MSG_NOSIGNAL); err != nil {
		t.Fatal(err)
	}
	// Keep the original keeper alive through receipt and every rejection check.
	if _, err = io.Copy(io.Discard, request); err != nil {
		t.Fatal(err)
	}
}

func apkKeeperTestPIDFDCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		value, err := os.Readlink("/proc/self/fd/" + entry.Name())
		if err == nil && strings.Contains(value, "pidfd") {
			count++
		}
	}
	return count
}

func TestAPKRemovalKeeperHandoffRejectsPacketsWithoutLeaking(t *testing.T) {
	for _, kind := range []string{"foreign-schema", "foreign-plan", "foreign-generation", "foreign-helper-parent", "unknown-field", "trailing-record", "truncated-packet", "truncated-rights", "missing-handle", "extra-handle", "no-handles", "wrong-original-descriptors"} {
		t.Run(kind, func(t *testing.T) {
			pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			receiver := os.NewFile(uintptr(pair[0]), "inert-packet-receiver")
			sender := os.NewFile(uintptr(pair[1]), "inert-packet-sender")
			defer receiver.Close()
			defer sender.Close()
			if err = unix.SetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
				t.Fatal(err)
			}
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			defer writer.Close()
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(t.Context(), self, "-test.run=^TestAPKRemovalKeeperHandoffSenderHelper$") // #nosec G204 -- Fixed inert helper in the exact current test executable.
			command.Env = append(os.Environ(), "SYSWARDEN_TEST_KEEPER_PACKET=inert-v1")
			command.ExtraFiles = []*os.File{sender, reader}
			var output bytes.Buffer
			command.Stdout = &output
			command.Stderr = &output
			command.WaitDelay = time.Second
			if err = command.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = writer.Close()
				if command.ProcessState == nil {
					_ = command.Process.Kill()
					_ = command.Wait()
				}
			}()
			keeper, err := observeAPKNativeProcess(t.Context(), command.Process.Pid)
			if err != nil {
				t.Fatal(err)
			}
			fd, err := unix.PidfdOpen(command.Process.Pid, 0)
			if err != nil {
				t.Fatal(err)
			}
			original := os.NewFile(uintptr(fd), "original-inert-keeper")
			defer original.Close()
			record, _ := apkKeeperJournalFixture(t, "syswarden-base")
			record.Keeper = keeper
			record.Plan.Supervisor.ParentPID = keeper.PID
			packet := apkRemovalKeeperReady{"syswarden-apk-removal-keeper-ready/v1", "", keeper, record.Helper}
			packet.PlanSHA256, err = apkRemovalBarrierPlanDigest(record.Plan)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "foreign-schema":
				packet.Schema = "foreign"
			case "foreign-plan":
				packet.PlanSHA256 = strings.Repeat("f", 64)
			case "foreign-generation":
				packet.Keeper.Start++
			case "foreign-helper-parent":
				packet.Helper.ParentPID = keeper.PID
			}
			if err = json.NewEncoder(writer).Encode(apkKeeperHandoffTestPacket{kind, packet}); err != nil {
				t.Fatal(err)
			}
			entry, err := apkRemovalPollFD(pair[0], unix.POLLIN)
			if err != nil {
				t.Fatal(err)
			}
			if err := waitAPKHandoffTestPacket(t.Context(), entry.Fd, time.Now, unix.Poll); err != nil {
				t.Fatal("inert packet missing", err)
			}
			before := apkKeeperTestPIDFDCount(t)
			got, err := receiveAPKRemovalKeeperHandoff(t.Context(), receiver, original, keeper, record.Plan)
			if err == nil || got != nil {
				t.Fatal("untrusted packet accepted", kind)
			}
			if after := apkKeeperTestPIDFDCount(t); after != before {
				t.Fatalf("rejected packet leaked original handles: %d -> %d", before, after)
			}
			if err = validateAPKRemovalProcessHandle(t.Context(), original, keeper); err != nil {
				t.Fatal("caller keeper handle lost", err)
			}
			if err = writer.Close(); err != nil {
				t.Fatal(err)
			}
			if err = command.Wait(); err != nil {
				t.Fatal("inert sender failed", err, output.String())
			}
		})
	}
}

// Only a readiness observation is safe to repeat. Leave the send, receive,
// rejection and handle ownership checks in the original fixture.
func waitAPKHandoffTestPacket(ctx context.Context, fd int32, now func() time.Time, poll func([]unix.PollFd, int) (int, error)) error {
	deadline := now().Add(5 * time.Second)
	for range 8 {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining := deadline.Sub(now())
		if remaining <= 0 {
			return context.DeadlineExceeded
		}
		set := []unix.PollFd{{Fd: fd, Events: unix.POLLIN}}
		// Round up a fractional millisecond, then check the absolute deadline
		// before accepting the observation, including after a late wakeup.
		timeout := int((remaining + time.Millisecond - 1) / time.Millisecond)
		n, err := poll(set, timeout)
		if cancelled := ctx.Err(); cancelled != nil {
			return cancelled
		}
		if !now().Before(deadline) {
			return context.DeadlineExceeded
		}
		if err == unix.EINTR && n == -1 {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return context.DeadlineExceeded
		}
		if n != 1 || set[0] != (unix.PollFd{Fd: fd, Events: unix.POLLIN, Revents: unix.POLLIN}) {
			return errors.New("unexpected inert packet readiness")
		}
		return nil
	}
	return unix.EINTR
}

func TestAPKTestPacketWaitRetriesOnlyInterruptedObservation(t *testing.T) {
	at := time.Now()
	calls := 0
	err := waitAPKHandoffTestPacket(t.Context(), 42, func() time.Time { return at }, func(set []unix.PollFd, timeout int) (int, error) {
		calls++
		if len(set) != 1 || set[0] != (unix.PollFd{Fd: 42, Events: unix.POLLIN}) || timeout != 5000-(calls-1)*1500 {
			t.Fatal("original descriptor, fresh events or remaining budget lost")
		}
		set[0].Revents = unix.POLLIN
		at = at.Add(1500 * time.Millisecond)
		if calls < 3 {
			return -1, unix.EINTR
		}
		return 1, nil
	})
	if err != nil || calls != 3 {
		t.Fatal("readiness was not verified after interruption", err, calls)
	}
}

func TestAPKTestPacketWaitRejectsAmbiguousResults(t *testing.T) {
	for _, tc := range []struct {
		name  string
		calls int
		want  error
	}{
		{"persistent", 8, unix.EINTR}, {"deadline", 1, context.DeadlineExceeded},
		{"late", 1, context.DeadlineExceeded}, {"timeout", 1, context.DeadlineExceeded},
		{"cancelled", 0, context.Canceled}, {"cancel-during-poll", 1, context.Canceled},
		{"terminal", 1, unix.EBADF}, {"compound", 1, unix.EIO}, {"conflict", 1, unix.EINTR},
		{"stale", 2, nil}, {"hangup", 1, nil}, {"invalid", 1, nil}, {"foreign", 1, nil}, {"count", 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.name == "cancelled" {
				cancel()
			}
			at := time.Now()
			calls := 0
			err := waitAPKHandoffTestPacket(ctx, 42, func() time.Time { return at }, func(set []unix.PollFd, _ int) (int, error) {
				calls++
				if tc.name == "stale" && calls == 2 {
					return 1, nil
				}
				set[0].Revents = unix.POLLIN
				switch tc.name {
				case "persistent", "stale":
					return -1, unix.EINTR
				case "deadline":
					at = at.Add(5 * time.Second)
					return -1, unix.EINTR
				case "late":
					at = at.Add(5 * time.Second)
				case "timeout":
					return 0, nil
				case "cancel-during-poll":
					cancel()
				case "terminal":
					return -1, unix.EBADF
				case "compound":
					return -1, errors.Join(unix.EINTR, unix.EIO)
				case "conflict":
					return 1, unix.EINTR
				case "hangup":
					set[0].Revents |= unix.POLLHUP
				case "invalid":
					set[0].Revents |= unix.POLLNVAL
				case "foreign":
					set[0].Fd++
				case "count":
					return 2, nil
				}
				return 1, nil
			})
			if err == nil || calls != tc.calls || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatal("unexpected observation result", err, calls)
			}
		})
	}
}
