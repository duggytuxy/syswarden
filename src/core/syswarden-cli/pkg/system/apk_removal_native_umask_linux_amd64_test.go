//go:build linux && amd64

package system

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalNativePrelockUmaskRequiresZeroMask(t *testing.T) {
	entry := apkRemovalNativeSyscall{Number: unix.SYS_UMASK, Arguments: [6]uint64{0, 1, 2, 3, 4, 5}}
	if err := apkRemovalNativeScalarSyscall(entry); err != nil {
		t.Fatal("exact pinned process-local umask refused", err)
	}
	for _, mask := range []uint64{1, 022, 077, 0777, 1 << 32, ^uint64(0)} {
		entry.Arguments[0] = mask
		if err := apkRemovalNativeScalarSyscall(entry); err == nil {
			t.Fatal("nonzero pre-lock umask admitted", mask)
		}
	}
}
