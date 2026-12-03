//go:build linux

package system

import (
	"bytes"
	"encoding/json"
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
			poll := []unix.PollFd{entry}
			n, err := unix.Poll(poll, 5000)
			if err != nil || n != 1 || poll[0].Revents&unix.POLLIN == 0 {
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
