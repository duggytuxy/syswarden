//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func apkRemovalDispatchTestPeer(t *testing.T) (context.Context, apkNativeProcess, *os.File) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	t.Cleanup(cancel)
	process, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.PidfdOpen(process.PID, 0)
	if err != nil {
		t.Fatal(err)
	}
	handle := os.NewFile(uintptr(fd), "apk-dispatch-test-original-peer")
	t.Cleanup(func() { _ = handle.Close() })
	return ctx, process, handle
}

func TestAPKRemovalDispatchOriginalPeerAndDescriptor(t *testing.T) {
	ctx, peer, handle := apkRemovalDispatchTestPeer(t)
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	if err := sendAPKRemovalDispatchPacket(ctx, left, []byte("original\n"), []*os.File{read}); err != nil {
		t.Fatal(err)
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, right, peer, handle, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer received.Close()
	if !bytes.Equal(received.raw, []byte("original\n")) || int(received.credentials.Pid) != os.Getpid() || len(received.files) != 1 {
		t.Fatal("original credential-bearing packet changed")
	}
	flags, err := unix.FcntlInt(received.files[0].Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("received original descriptor is not close-on-exec", err)
	}
	if _, err := write.Write([]byte{'x'}); err != nil {
		t.Fatal(err)
	}
	var value [1]byte
	if _, err := io.ReadFull(received.files[0], value[:]); err != nil || value[0] != 'x' {
		t.Fatal("received descriptor lost original pipe custody", err)
	}
}

func TestAPKRemovalDispatchRefusalClosesReceivedDescriptors(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		t.Run(map[bool]string{false: "unexpected-descriptor", true: "truncated-packet"}[oversized], func(t *testing.T) {
			ctx, peer, handle := apkRemovalDispatchTestPeer(t)
			left, right, err := newAPKRemovalDispatchSocketPair()
			if err != nil {
				t.Fatal(err)
			}
			defer left.Close()
			defer right.Close()
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			defer write.Close()
			if oversized {
				_, err = unix.SendmsgN(int(left.Fd()), bytes.Repeat([]byte{'x'}, apkRemovalDispatchPacketLimit+1), unix.UnixRights(int(write.Fd())), nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
			} else {
				err = sendAPKRemovalDispatchPacket(ctx, left, []byte("unexpected\n"), []*os.File{write})
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := write.Close(); err != nil {
				t.Fatal(err)
			}
			if received, err := receiveAPKRemovalDispatchPacket(ctx, right, peer, handle, 0); err == nil || received != nil {
				t.Fatal("unexpected packet inventory admitted")
			}
			if err := read.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var value [1]byte
			if _, err := read.Read(value[:]); !errors.Is(err, io.EOF) {
				t.Fatal("refused received writer descriptor leaked", err)
			}
		})
	}
}

func TestAPKRemovalDispatchRejectsChangedOriginalGeneration(t *testing.T) {
	ctx, peer, handle := apkRemovalDispatchTestPeer(t)
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()
	if err := sendAPKRemovalDispatchPacket(ctx, left, []byte("original\n"), nil); err != nil {
		t.Fatal(err)
	}
	changed := peer
	changed.Start++
	if received, err := receiveAPKRemovalDispatchPacket(ctx, right, changed, handle, 0); err == nil || received != nil {
		t.Fatal("numeric PID without its original generation admitted")
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, right, peer, handle, 0)
	if err != nil {
		t.Fatal("original packet was consumed before invalid peer refusal", err)
	}
	if err := received.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAPKRemovalDispatchPlanDoesNotBorrowCallerSlices(t *testing.T) {
	record, _ := apkKeeperJournalFixture(t, "syswarden-base")
	record.Plan.Warnings = []string{"original diagnostic"}
	raw, err := apkExecutionJSON(record.Plan)
	if err != nil {
		t.Fatal(err)
	}
	var copy apkRemovalBarrierPlan
	if err := decodeAPKTransitionJSON(raw, &copy); err != nil {
		t.Fatal(err)
	}
	digest, err := apkRemovalBarrierPlanDigest(record.Plan)
	if err != nil {
		t.Fatal(err)
	}
	record.Plan.Gate.Content[0] = 'x'
	record.Plan.Hooks.Entries[0].Content[0] = 'y'
	record.Plan.Hooks.Entries[0].Path = "changed"
	record.Plan.Warnings[0] = "changed"
	after, err := apkRemovalBarrierPlanDigest(copy)
	if err != nil || after != digest || copy.Warnings[0] != "original diagnostic" {
		t.Fatal("retained plan borrowed caller-controlled evidence", err)
	}
}
