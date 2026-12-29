//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalAnonymousDiagnosticsOwnNoExecutableOrNamedFile(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	d, err := newAPKRemovalDiagnostics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.CloseAfterReaping(ctx); err != nil {
			t.Error(err)
		}
	}()
	if d.identity.Mode != unix.S_IFREG|0600 || d.identity.Links != 0 || d.identity.Size != 0 {
		t.Fatal("prospective anonymous diagnostics metadata differs")
	}
	if err := d.write.Chmod(0700); !errors.Is(err, unix.EPERM) { // #nosec G302 -- [0700] Attempt to add execution to anonymous diagnostics and verify the kernel refuses it.
		t.Fatal("anonymous diagnostics gained executable permission", err)
	}
	if _, err := d.write.Write([]byte("first\n")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Ftruncate(int(d.write.Fd()), 0); !errors.Is(err, unix.EPERM) {
		t.Fatal("anonymous diagnostics could discard an existing prefix", err)
	}
	if _, err := d.write.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if _, err := d.write.Write([]byte("second\n")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		raw, err := d.readSnapshot(ctx)
		if err != nil || !bytes.Equal(raw, []byte("first\nsecond\n")) {
			t.Fatal("anonymous original diagnostics lost append or offset-read custody", string(raw), err)
		}
	}
	copy := *d
	if err := copy.CloseAfterReaping(ctx); err == nil {
		t.Fatal("copied diagnostics closed original descriptor custody")
	}
	if err := d.check(); err != nil {
		t.Fatal(err)
	}
}

func TestAPKRemovalAnonymousDiagnosticsRefusesOversizedObservation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	d, err := newAPKRemovalDiagnostics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.CloseAfterReaping(ctx); err != nil {
			t.Error(err)
		}
	}()
	if _, err := d.write.Write(bytes.Repeat([]byte{'x'}, apkRemovalDiagnosticsLimit+1)); err != nil {
		t.Fatal(err)
	}
	if raw, err := d.readSnapshot(ctx); err == nil || raw != nil {
		t.Fatal("oversized anonymous diagnostic observation admitted")
	}
}

func TestAPKRemovalPrelockGuardRejectsUnboundedVectorsAndOutputSeek(t *testing.T) {
	b := &apkRemovalFamilyLockBoundary{}
	for _, number := range []uint64{unix.SYS_READV, unix.SYS_WRITEV} {
		if err := b.checkEntry(t.Context(), apkRemovalNativeSyscall{Number: number, Arguments: [6]uint64{1, 0, 1}}); err == nil {
			t.Fatal("uninspected vector bytes admitted before native lock", number)
		}
	}
	if err := b.checkEntry(t.Context(), apkRemovalNativeSyscall{Number: unix.SYS_LSEEK, Arguments: [6]uint64{1, 1 << 40}}); err == nil {
		t.Fatal("diagnostic seek escaped total output accounting")
	}
}
