//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalOriginalTransferRequiresActualOwners(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var absent *apkRemovalKeeperStoppedLock
	if err := absent.SendOriginalSnapshot(ctx); err == nil {
		t.Fatal("missing keeper transferred a snapshot")
	}
	c := &apkRemovalKeeperStoppedLock{}
	c.owner = c
	copied := &apkRemovalKeeperStoppedLock{owner: c}
	for _, value := range []*apkRemovalKeeperStoppedLock{c, copied} {
		if err := value.SendOriginalSnapshot(ctx); err == nil {
			t.Fatal("unissued original snapshot transferred")
		}
	}
	if c.failed || c.closed || c.original != nil {
		t.Fatal("rejected transfer changed original keeper")
	}
	if aborted, err := receiveAPKRemovalGuardedOriginalOrAbort(ctx, nil, nil); err == nil || aborted {
		t.Fatal("missing actual supervisor produced a phase result")
	}
	r := &apkRemovalSupervisorOriginal{}
	r.owner = r
	copiedReceiver := *r
	if err := copiedReceiver.CloseAfterReaping(ctx); err == nil || r.closed {
		t.Fatal("copied receiver closed original custody")
	}
	if err := r.CloseAfterReaping(ctx); err == nil || r.closed {
		t.Fatal("unreaped receiver closed original custody")
	}
}

// Real SCM_RIGHTS and SCM_CREDENTIALS prove the component transports the same
// sealed anonymous inode. This is not an original keeper/supervisor role test.
func TestAPKRemovalOriginalTransferPreservesActualSealedDescriptor(t *testing.T) {
	ctx, peer, handle := apkRemovalDispatchTestPeer(t)
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()
	binding, world, database := apkRemovalSnapshotTestBinding("syswarden-base")
	snapshot, digest, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	identity, err := attestAPKRemovalSnapshotFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	offer := apkRemovalStoppedOriginalOffer{Binding: binding, SnapshotSHA256: digest, SnapshotIdentity: apkTransitionStat(&identity)}
	raw, err := apkExecutionJSON(apkRemovalStoppedOriginalExchange{apkRemovalStoppedOriginalExchangeSchema, "deliver", strings.Repeat("a", 64), strings.Repeat("b", 64)})
	if err != nil {
		t.Fatal(err)
	}
	if err := sendAPKRemovalDispatchPacket(ctx, left, raw, []*os.File{snapshot}); err != nil {
		t.Fatal(err)
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, right, peer, handle, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer received.Close()
	if err := attestAPKRemovalTransportedOriginal(received.files[0], offer); err != nil {
		t.Fatal("original descriptor refused", err)
	}
	flags, err := unix.FcntlInt(received.files[0].Fd(), unix.F_GETFD, 0)
	if err != nil || flags != unix.FD_CLOEXEC {
		t.Fatal("received descriptor is not close-on-exec", err)
	}
	// An identical resealing has identical content but a different kernel inode.
	substitute, _, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
	if err != nil {
		t.Fatal(err)
	}
	defer substitute.Close()
	if err := attestAPKRemovalTransportedOriginal(substitute, offer); err == nil {
		t.Fatal("resealed substitute became the original transported inode")
	}
	changed := offer
	changed.SnapshotSHA256 = strings.Repeat("c", 64)
	if err := attestAPKRemovalTransportedOriginal(received.files[0], changed); err == nil {
		t.Fatal("changed original digest admitted")
	}
	changed = offer
	changed.Binding.StartTicks++
	if err := attestAPKRemovalTransportedOriginal(received.files[0], changed); err == nil {
		t.Fatal("changed supervisor generation admitted")
	}
	if err := received.Close(); err != nil {
		t.Fatal(err)
	}
	if err := attestAPKRemovalTransportedOriginal(snapshot, offer); err != nil {
		t.Fatal("received-reference close released keeper original", err)
	}
}

func TestAPKRemovalOriginalExchangeRejectsReplayAndUnexpectedDescriptors(t *testing.T) {
	for _, kind := range []string{"exact", "operation", "offer", "challenge", "extra-field", "unexpected-descriptor"} {
		t.Run(kind, func(t *testing.T) {
			ctx, peer, handle := apkRemovalDispatchTestPeer(t)
			left, right, err := newAPKRemovalDispatchSocketPair()
			if err != nil {
				t.Fatal(err)
			}
			defer left.Close()
			defer right.Close()
			digest, challenge := strings.Repeat("a", 64), strings.Repeat("b", 64)
			packet := apkRemovalStoppedOriginalExchange{apkRemovalStoppedOriginalExchangeSchema, "retained", digest, challenge}
			switch kind {
			case "operation":
				packet.Operation = "challenge"
			case "offer":
				packet.OfferSHA256 = strings.Repeat("c", 64)
			case "challenge":
				packet.Challenge = strings.Repeat("d", 64)
			}
			raw, err := apkExecutionJSON(packet)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "extra-field" {
				raw = []byte(strings.Replace(string(raw), "{", "{\"grant\":true,", 1))
			}
			var descriptors []*os.File
			var read, write *os.File
			if kind == "unexpected-descriptor" {
				read, write, err = os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer read.Close()
				defer write.Close()
				descriptors = []*os.File{write}
			}
			if err := sendAPKRemovalDispatchPacket(ctx, left, raw, descriptors); err != nil {
				t.Fatal(err)
			}
			if write != nil {
				if err := write.Close(); err != nil {
					t.Fatal(err)
				}
			}
			result, err := receiveAPKRemovalOriginalExchange(ctx, right, handle, peer, "retained", digest, challenge)
			if kind == "exact" {
				if err != nil || result != challenge {
					t.Fatal("exact original receipt refused", err)
				}
			} else if err == nil || result != "" {
				t.Fatal("mismatched or replayed receipt admitted")
			}
			if read != nil {
				if err := read.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				var value [1]byte
				if n, err := read.Read(value[:]); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatal("refused descriptor remained live", n, err)
				}
			}
		})
	}
}

// A refused write may update shmem mtime and ctime before its seal check. Keep
// this adversarial operation on a separate original so lifetime and identity
// mismatch tests above remain independent of that kernel metadata side effect.
func TestAPKRemovalOriginalTransferredSealsRefuseWrite(t *testing.T) {
	ctx, peer, handle := apkRemovalDispatchTestPeer(t)
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()
	binding, world, database := apkRemovalSnapshotTestBinding("syswarden-base")
	snapshot, digest, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if err := sendAPKRemovalDispatchPacket(ctx, left, []byte("private-seal-fixture\n"), []*os.File{snapshot}); err != nil {
		t.Fatal(err)
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, right, peer, handle, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer received.Close()
	if _, err := attestAPKRemovalSnapshotFile(received.files[0]); err != nil {
		t.Fatal(err)
	}
	if n, err := received.files[0].WriteAt([]byte("x"), 0); n != 0 || !errors.Is(err, unix.EPERM) {
		t.Fatal("received original lost kernel write exclusion", n, err)
	}
	// Require unchanged bytes and full seals. The production transport's stricter
	// exact timestamp identity remains unchanged and may refuse this abused inode.
	actual, err := digestAPKRemovalSnapshot(snapshot)
	if err != nil || actual != digest {
		t.Fatal("refused write changed original bytes or seals", err)
	}
	if _, err := readAPKRemovalOriginalSnapshot(received.files[0], digest, binding); err != nil {
		t.Fatal(err)
	}
}
