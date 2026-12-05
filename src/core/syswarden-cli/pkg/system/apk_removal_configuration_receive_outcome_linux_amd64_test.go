//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Cancellation follows the actual kernel arrival of an additional reference to
// this exact pipe inode. It is independent of context call count and contains no
// production callback or fabricated role owner. Done and Err use the same real
// cancelable context once the observable SCM_RIGHTS event has happened.
type apkConfigurationArrivalCancellation struct {
	context.Context
	cancel context.CancelFunc
	device uint64
	inode  uint64
	before int
}

func apkConfigurationReferenceCount(device, inode uint64) (int, error) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0, err
	}
	count := 0
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			return 0, err
		}
		var identity unix.Stat_t
		if err := unix.Fstat(fd, &identity); err != nil {
			if errors.Is(err, unix.EBADF) {
				continue
			}
			return 0, err
		}
		if uint64(identity.Dev) == device && identity.Ino == inode {
			count++
		}
	}
	return count, nil
}

func (c *apkConfigurationArrivalCancellation) Err() error {
	count, err := apkConfigurationReferenceCount(c.device, c.inode)
	if err != nil || count > c.before {
		c.cancel()
	}
	return c.Context.Err()
}

func TestAPKConfigurationActualReceiveCancellationRetainsConsumedOutcome(t *testing.T) {
	for _, strict := range []bool{false, true} {
		name := "phase-owner-retains"
		if strict {
			name = "legacy-wrapper-closes"
		}
		t.Run(name, func(t *testing.T) {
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
			var identity unix.Stat_t
			if err := unix.Fstat(int(write.Fd()), &identity); err != nil {
				t.Fatal(err)
			}
			count, err := apkConfigurationReferenceCount(uint64(identity.Dev), identity.Ino)
			if err != nil || count != 2 {
				t.Fatal("original pipe descriptor inventory differs", count, err)
			}
			base, cancel := context.WithCancel(ctx)
			defer cancel()
			canceled := &apkConfigurationArrivalCancellation{Context: base, cancel: cancel, device: uint64(identity.Dev), inode: identity.Ino, before: count}
			if err := sendAPKRemovalDispatchPacket(ctx, left, []byte("original-reference"), []*os.File{write}); err != nil {
				t.Fatal(err)
			}
			if canceled.Err() != nil {
				t.Fatal("queued rights canceled before actual receipt")
			}
			if strict {
				packet, err := receiveAPKRemovalDispatchPacket(canceled, right, peer, handle, 1)
				if !errors.Is(err, context.Canceled) || packet != nil && len(packet.files) != 0 {
					t.Fatal("legacy wrapper changed cancellation/refusal contract", packet, err)
				}
			} else {
				packet, consumed, err := receiveAPKRemovalDispatchPacketInventoryOutcome(canceled, right, peer, handle, []int{0, 1})
				if packet != nil {
					defer packet.Close()
				}
				if !consumed || !errors.Is(err, context.Canceled) || packet == nil || len(packet.files) != 1 {
					t.Fatal("actual consumed reference was lost after receipt cancellation", consumed, packet, err)
				}
				if !bytes.Equal(packet.raw, []byte("original-reference")) || int(packet.credentials.Pid) != peer.PID {
					t.Fatal("retained reference lacks original packet credentials")
				}
				if _, err := packet.files[0].Stat(); err != nil {
					t.Fatal("trailing cancellation silently closed reference", err)
				}
				if err := packet.Close(); err != nil {
					t.Fatal(err)
				}
			}
			// The next read must see the next datagram, proving the failed
			// receive actually consumed its message rather than timing out first.
			if err := sendAPKRemovalDispatchPacket(ctx, left, []byte("next-control"), nil); err != nil {
				t.Fatal(err)
			}
			next, err := receiveAPKRemovalDispatchPacket(ctx, right, peer, handle, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer next.Close()
			if !bytes.Equal(next.raw, []byte("next-control")) {
				t.Fatal("consumed packet was read again")
			}
			if err := write.Close(); err != nil {
				t.Fatal(err)
			}
			if err := read.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if n, err := read.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatal("closed received reference leaked", n, err)
			}
		})
	}
}

func TestAPKConfigurationActualReceiveTracksRefusedAndUnconsumedPackets(t *testing.T) {
	ctx, peer, handle := apkRemovalDispatchTestPeer(t)
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()
	if err := sendAPKRemovalDispatchPacket(ctx, left, []byte("still-queued"), nil); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	packet, consumed, err := receiveAPKRemovalDispatchPacketInventoryOutcome(canceled, right, peer, handle, []int{0, 1})
	if err == nil || packet != nil || consumed {
		t.Fatal("pre-receive cancellation claimed consumption")
	}
	packet, consumed, err = receiveAPKRemovalDispatchPacketInventoryOutcome(ctx, right, peer, handle, []int{1})
	if err == nil || packet != nil || !consumed {
		t.Fatal("actual inventory refusal failed to record consumption")
	}
	if err := sendAPKRemovalDispatchPacket(ctx, left, []byte("after-refusal"), nil); err != nil {
		t.Fatal(err)
	}
	packet, err = receiveAPKRemovalDispatchPacket(ctx, right, peer, handle, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	if !bytes.Equal(packet.raw, []byte("after-refusal")) {
		t.Fatal("refused packet remained queued")
	}
}

// A zero-rights closure can expire after actual datagram consumption too. This
// transport regression retains the raw packet for fresh-context settlement; it
// deliberately constructs no outside/keeper owner or closure permission.
type apkConfigurationDatagramCancellation struct {
	context.Context
	cancel context.CancelFunc
	socket int
}

func (c *apkConfigurationDatagramCancellation) Err() error {
	remaining, err := unix.IoctlGetInt(c.socket, unix.TIOCINQ)
	if err != nil || remaining == 0 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestAPKConfigurationActualZeroRightsCancellationPreservesPendingPacket(t *testing.T) {
	ctx, peer, handle := apkRemovalDispatchTestPeer(t)
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()
	raw := []byte("zero-rights closure transport fixture\n")
	if err := sendAPKRemovalDispatchPacket(ctx, left, raw, nil); err != nil {
		t.Fatal(err)
	}
	base, cancel := context.WithCancel(ctx)
	defer cancel()
	canceled := &apkConfigurationDatagramCancellation{Context: base, cancel: cancel, socket: int(right.Fd())}
	if canceled.Err() != nil {
		t.Fatal("queued zero-rights packet canceled before receive")
	}
	pending, consumed, err := receiveAPKRemovalDispatchPacketInventoryOutcome(canceled, right, peer, handle, []int{0, 1})
	if pending != nil {
		defer pending.Close()
	}
	if !consumed || !errors.Is(err, context.Canceled) || pending == nil || len(pending.files) != 0 {
		t.Fatal("consumed zero-rights packet lost on trailing cancellation", consumed, pending, err)
	}
	if err := validateAPKRemovalProcessHandle(ctx, handle, peer); err != nil {
		t.Fatal("fresh original peer check failed", err)
	}
	if !bytes.Equal(pending.raw, raw) || int(pending.credentials.Pid) != peer.PID {
		t.Fatal("pending packet did not retain exact admitted original data")
	}
	if err := sendAPKRemovalDispatchPacket(ctx, left, []byte("next"), nil); err != nil {
		t.Fatal(err)
	}
	next, err := receiveAPKRemovalDispatchPacket(ctx, right, peer, handle, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if !bytes.Equal(next.raw, []byte("next")) {
		t.Fatal("pending packet was consumed twice")
	}
}
