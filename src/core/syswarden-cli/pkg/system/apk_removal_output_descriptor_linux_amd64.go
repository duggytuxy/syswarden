//go:build linux && amd64

package system

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// Only the original anonymous diagnostics owner admits this metadata path.
// A memfd's internal shmem mount need not occur in namespace mountinfo. Named
// output and every database/runtime descriptor retain their mounted checks.
// The controller calls this only while the original native task is stopped.
func (b *apkRemovalFamilyLockBoundary) nativeOutputDescriptor(number int) (identity apkTransitionIdentity, raw string, result error) {
	if b == nil || b.owner != b || b.closed || !b.armed || b.family == nil || number != 1 && number != 2 {
		return identity, "", errors.New("APK diagnostic descriptor lacks its original stopped boundary")
	}
	if b.diagnostics == nil {
		identity, _, raw, result = b.nativeDescriptor(number)
		return identity, raw, result
	}
	d := b.diagnostics
	if d.mu == nil {
		return identity, "", errors.New("APK anonymous output lacks original diagnostics custody")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.owner != d || d.family != b.family || b.output != d.identity {
		return identity, "", errors.New("APK anonymous output differs from its original bound owner")
	}
	if err := d.check(); err != nil {
		return identity, "", err
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return identity, "", err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	name := strconv.Itoa(b.native.PID) + "/fdinfo/" + strconv.Itoa(number)
	before, err := readBoundedFirewallRemovalProcFile(proc, name, 4096)
	if err != nil {
		return identity, "", err
	}
	descriptors, err := proc.Open(strconv.Itoa(b.native.PID) + "/fd")
	if err != nil {
		return identity, "", err
	}
	defer func() { result = errors.Join(result, descriptors.Close()) }()
	// O_PATH takes metadata custody without another writable description.
	fd, err := unix.Openat(int(descriptors.Fd()), strconv.Itoa(number), unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return identity, "", err
	}
	file := os.NewFile(uintptr(fd), "apk-original-anonymous-output-metadata")
	info, statErr := file.Stat()
	closeErr := file.Close()
	if statErr != nil || closeErr != nil {
		return identity, "", errors.Join(statErr, closeErr)
	}
	identity = apkTransitionStat(info.Sys().(*syscall.Stat_t))
	if identity.Size < 0 || identity.Size > apkRemovalDiagnosticsLimit {
		return identity, "", errors.New("APK anonymous output exceeds its fixed byte bound")
	}
	// Append writes may change only size and inode timestamps. The original
	// retained descriptors independently check exact no-exec/shrink/seal bits.
	stable := identity
	stable.Size, stable.ModifiedSec, stable.ModifiedNS, stable.ChangedSec, stable.ChangedNS = d.identity.Size, d.identity.ModifiedSec, d.identity.ModifiedNS, d.identity.ChangedSec, d.identity.ChangedNS
	after, err := readBoundedFirewallRemovalProcFile(proc, name, 4096)
	if err != nil || !bytes.Equal(before, after) || stable != d.identity || !apkRemovalNativeFDFlags(string(after), unix.O_WRONLY|unix.O_APPEND) {
		return identity, "", errors.Join(errors.New("APK anonymous output lost its original inode or append-only descriptor"), err)
	}
	if err := d.check(); err != nil {
		return identity, "", err
	}
	return identity, string(after), nil
}
