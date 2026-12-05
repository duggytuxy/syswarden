//go:build linux && amd64

package system

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalRejectsUnrepresentablePollDescriptorBeforeReaping(t *testing.T) {
	for _, fd := range []int{-1, 1 << 31, 1<<32 + 3} {
		poll := func([]unix.PollFd, int) (int, error) {
			t.Fatal("invalid descriptor reached poll")
			return 0, nil
		}
		if err := waitAPKRemovalFamilyReapedWith(map[int]int{1: fd}, time.Now(), poll, time.Now, time.Sleep); err == nil {
			t.Fatalf("accepted unrepresentable poll descriptor %d", fd)
		}
	}
}

func TestAPKRemovalSyscallExitPreservesSignedErrno(t *testing.T) {
	var raw [88]byte
	raw[0], raw[32] = unix.PTRACE_SYSCALL_INFO_EXIT, 1
	binary.LittleEndian.PutUint32(raw[4:8], unix.AUDIT_ARCH_X86_64)
	want := -int64(unix.ENOENT)
	if _, err := binary.Encode(raw[24:32], binary.LittleEndian, want); err != nil {
		t.Fatal(err)
	}
	exit, err := decodeAPKRemovalNativeSyscall(raw[:], 33)
	if err != nil || !exit.Error || exit.Result != want {
		t.Fatalf("signed native errno changed: %+v, %v", exit, err)
	}
}

func TestAPKRemovalNativeCloseStaysWithinOriginalDescriptorRange(t *testing.T) {
	boundary := apkRemovalFamilyLockBoundary{opened: map[int]apkRemovalNativeOpenedInput{4: {kind: "input"}}}
	for _, fd := range []uint64{0, 2, 5, 256, 1<<32 + 4, ^uint64(0)} {
		entry := apkRemovalNativeSyscall{Number: unix.SYS_CLOSE, Arguments: [6]uint64{fd}}
		if err := boundary.checkExit(t.Context(), entry, apkRemovalNativeSyscall{}); err == nil {
			t.Fatalf("accepted an unowned close result for %d", fd)
		}
		if len(boundary.opened) != 1 || boundary.opened[4].kind != "input" {
			t.Fatal("an invalid close changed the original descriptor inventory")
		}
	}
	entry := apkRemovalNativeSyscall{Number: unix.SYS_CLOSE, Arguments: [6]uint64{4}}
	if err := boundary.checkExit(t.Context(), entry, apkRemovalNativeSyscall{}); err != nil || len(boundary.opened) != 0 {
		t.Fatalf("original bounded close did not retire its descriptor: %v", err)
	}
}

func TestAPKRemovalConsumerRequiresOriginalImageAncestry(t *testing.T) {
	f := newAPKRemovalConsumerFixture(t)
	if _, err := f.scanner.removalConsumerImage(f.scanner.cliPath, f.images.CLI); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	root, err := os.OpenRoot(work)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.Symlink(filepath.Dir(f.scanner.cliPath), "alias"); err != nil {
		t.Fatal(err)
	}
	aliased := filepath.Join(work, "alias", filepath.Base(f.scanner.cliPath))
	if _, err := f.scanner.removalConsumerImage(aliased, f.images.CLI); err == nil {
		t.Fatal("an alternate directory link admitted the genuine image")
	}
}
