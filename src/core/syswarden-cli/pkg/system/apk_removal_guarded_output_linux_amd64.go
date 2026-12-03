//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Observe only the original guarded launch's anonymous diagnostics while native
// is live at the prompt or waiting for its original helper. The caller retains
// that barrier. This point-in-time read supplies neither a stop nor permission
// to confirm, resume, acknowledge a hook or erase a package. The named-file,
// six-argument observer remains a separate unchanged contract.
func observeAPKRemovalGuardedOutput(ctx context.Context, diagnostics *apkRemovalDiagnostics, native apkNativeProcess, handle *os.File, selected string) (_ apkRemovalOutputObservation, _ []byte, result error) {
	var empty apkRemovalOutputObservation
	if ctx == nil || diagnostics == nil || diagnostics.mu == nil || native.PID <= 1 || native.Start == 0 || !validSHA256(native.Executable.SHA256) {
		return empty, nil, errors.New("APK guarded output requires original diagnostics and native process custody")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return empty, nil, errors.New("APK guarded output requires a finite observation deadline")
	}
	if err := ctx.Err(); err != nil {
		return empty, nil, err
	}
	d := diagnostics
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.owner != d || d.family == nil || d.family.PID != native.PID || handle == nil || d.family.lockBoundary == nil || d.family.lockBoundary.diagnostics != d || d.family.lockBoundary.native != native {
		return empty, nil, errors.New("APK guarded output differs from its original native family")
	}
	select {
	case <-d.family.done:
		return empty, nil, errors.New("APK guarded output family is already closed")
	default:
	}
	if err := d.check(); err != nil {
		return empty, nil, err
	}
	arguments, err := apkRemovalStoppedNativeArguments(selected)
	if err != nil {
		return empty, nil, err
	}
	wantArgs := []byte(strings.Join(append(arguments, ""), "\x00"))
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return empty, nil, err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	prefix := strconv.Itoa(native.PID) + "/"
	checkProcess := func() error {
		current, err := observeAPKNativeProcess(ctx, native.PID)
		if err != nil || current != native {
			return errors.Join(errors.New("APK guarded output original native process changed"), err)
		}
		args, err := readBoundedFirewallRemovalProcFile(proc, prefix+"cmdline", 4096)
		if err != nil || !bytes.Equal(args, wantArgs) {
			return errors.Join(errors.New("APK guarded output is not the exact stopped-native argument profile"), err)
		}
		return d.family.lockBoundary.checkNativeRepositories(ctx, int(handle.Fd()))
	}
	if err := checkProcess(); err != nil {
		return empty, nil, err
	}
	info, err := d.read.Stat()
	if err != nil {
		return empty, nil, err
	}
	expected := apkTransitionStat(info.Sys().(*syscall.Stat_t))
	if expected.Size <= 0 || expected.Size > apkRemovalDiagnosticsLimit {
		return empty, nil, errors.New("APK guarded output is empty or exceeds its fixed byte bound")
	}
	descriptors, err := proc.Open(prefix + "fd")
	if err != nil {
		return empty, nil, err
	}
	defer func() { result = errors.Join(result, descriptors.Close()) }()
	checkDescriptor := func(number int) (raw []byte, result error) {
		name := strconv.Itoa(number)
		before, err := readBoundedFirewallRemovalProcFile(proc, prefix+"fdinfo/"+name, 4096)
		if err != nil {
			return nil, err
		}
		// O_PATH obtains metadata only. Read bytes through d.read, never a new
		// native writer or an unverified descriptor target. The retained owner
		// independently checks exact no-exec, shrink and seal-seal bits.
		fd, err := unix.Openat(int(descriptors.Fd()), name, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		file := os.NewFile(uintptr(fd), "apk-original-guarded-output-metadata")
		info, statErr := file.Stat()
		closeErr := file.Close()
		if statErr != nil || closeErr != nil {
			return nil, errors.Join(statErr, closeErr)
		}
		after, err := readBoundedFirewallRemovalProcFile(proc, prefix+"fdinfo/"+name, 4096)
		if err != nil || !bytes.Equal(before, after) || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != expected || !apkRemovalNativeFDFlags(string(after), unix.O_WRONLY|unix.O_APPEND) {
			return nil, errors.Join(errors.New("APK guarded stdout or stderr lost its original append-only inode"), err)
		}
		return after, ctx.Err()
	}
	var before [2][]byte
	for index := range before {
		before[index], err = checkDescriptor(index + 1)
		if err != nil {
			return empty, nil, err
		}
	}
	data, err := io.ReadAll(io.NewSectionReader(d.read, 0, expected.Size+1))
	if err != nil || int64(len(data)) != expected.Size {
		return empty, nil, errors.Join(errors.New("APK guarded output changed during its bounded read"), err)
	}
	if err := checkProcess(); err != nil {
		return empty, nil, err
	}
	for index := range before {
		after, err := checkDescriptor(index + 1)
		if err != nil || !bytes.Equal(before[index], after) {
			return empty, nil, errors.Join(errors.New("APK guarded output descriptor changed during observation"), err)
		}
	}
	if err := d.check(); err != nil {
		return empty, nil, err
	}
	final, err := d.read.Stat()
	if err != nil || apkTransitionStat(final.Sys().(*syscall.Stat_t)) != expected {
		return empty, nil, errors.Join(errors.New("APK guarded output retained identity changed during observation"), err)
	}
	return apkRemovalOutputObservation{Native: native, Output: expected, SHA256: apkTransitionDigest(data)}, data, ctx.Err()
}
