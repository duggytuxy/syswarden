//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The expected image comes from the caller's independent admission. A matching
// executable alone does not authorize package removal or a dependency plan.
func attestAPKRemovalChildExecutable(file *os.File, expected nativeActivationRuntimeFile) error {
	if file == nil || !validSHA256(expected.SHA256) {
		return errors.New("APK removal child executable binding is absent")
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 ||
		info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0111 == 0 || st.Nlink != 1 ||
		int64(st.Uid) != int64(os.Geteuid()) || int64(st.Gid) != int64(os.Getegid()) ||
		info.Size() < 64 || info.Size() > maximumAPKExecutionHelperBytes || apkTransitionStat(st) != expected.Identity {
		return errors.New("APK removal child executable metadata differs from its protected binding")
	}
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_PATH != 0 {
		return errors.Join(errors.New("APK removal child executable is not held read-only"), err)
	}
	if _, err := unix.Fgetxattr(int(file.Fd()), "security.capability", nil); !errors.Is(err, unix.ENODATA) {
		return errors.Join(errors.New("APK removal child executable capability absence is unproven"), err)
	}
	// Inspect the ELF prefix from the same byte stream as the digest. The
	// section reader leaves the retained descriptor's offset untouched.
	reader := io.NewSectionReader(file, 0, info.Size()+1)
	digest := sha256.New()
	var header [20]byte
	if _, err := io.ReadFull(io.TeeReader(reader, digest), header[:]); err != nil {
		return errors.Join(errors.New("APK removal child executable bytes differ from their binding"), err)
	}
	remaining, err := io.Copy(digest, reader)
	if err != nil || remaining != info.Size()-int64(len(header)) || hex.EncodeToString(digest.Sum(nil)) != expected.SHA256 {
		return errors.Join(errors.New("APK removal child executable bytes differ from their binding"), err)
	}
	// ELF64, little-endian, current version, x86_64. Shebang execution would
	// introduce an unbound interpreter and different descriptor requirements.
	if !bytes.Equal(header[:7], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1}) ||
		(header[16] != 2 && header[16] != 3) || header[17] != 0 || header[18] != 62 || header[19] != 0 {
		return errors.New("APK removal child executable is not a supported native ELF image")
	}
	after, err := file.Stat()
	if err != nil || apkTransitionStat(after.Sys().(*syscall.Stat_t)) != expected.Identity {
		return errors.Join(errors.New("APK removal child executable changed during verification"), err)
	}
	return nil
}

// The caller is a disposable child on a locked OS thread and must exec or exit
// afterward. Closing on exec applies to every descriptor above standard I/O,
// including unknown high-numbered descriptors, without a best-effort fallback.
// The final syscall unshares the descriptor table from other runtime threads.
// This protects only the direct native child; native hook descendants and
// durable recovery require separate custody before public dispatch is allowed.
func prepareAPKRemovalChildExec(ctx context.Context, parent apkNativeProcess, file *os.File, expected nativeActivationRuntimeFile) error {
	if ctx == nil || ctx.Err() != nil || parent.PID <= 1 || parent.Start == 0 || !validSHA256(parent.Executable.SHA256) {
		return errors.New("APK removal child requires an exact live passive parent")
	}
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0, 0, 0); err != nil {
		return err
	}
	verifyParent := func() error {
		var signal int32
		_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, unix.PR_GET_PDEATHSIG, uintptr(unsafe.Pointer(&signal)), 0, 0, 0, 0) // #nosec G103 -- The immediate synchronous syscall pins the Linux int32 until the kernel write completes.
		if errno != 0 || signal != int32(syscall.SIGKILL) || os.Getppid() != parent.PID {
			return errors.Join(errors.New("APK removal child lost its original parent or death signal"), errno)
		}
		observed, err := observeAPKNativeProcess(ctx, parent.PID)
		if err != nil || observed != parent {
			return errors.Join(errors.New("APK removal child passive parent identity changed"), err)
		}
		return nil
	}
	if err := verifyParent(); err != nil {
		return err
	}
	if err := attestAPKRemovalChildExecutable(file, expected); err != nil {
		return err
	}
	if err := verifyParent(); err != nil {
		return err
	}
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC|unix.CLOSE_RANGE_UNSHARE); err != nil {
		return fmt.Errorf("APK removal child descriptor containment is unavailable: %w", err)
	}
	return nil
}

// This is deliberately not connected to the installed CLI. Its caller still
// owes native planning, exclusion, complete original/terminal state and recovery.
func execAPKRemovalChild(ctx context.Context, parent apkNativeProcess, file *os.File, expected nativeActivationRuntimeFile, selected string) error {
	arguments, err := apkRemovalNativeArguments(selected)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := prepareAPKRemovalChildExec(ctx, parent, file, expected); err != nil {
		return err
	}
	err = unix.Exec(fmt.Sprintf("/proc/self/fd/%d", file.Fd()), arguments, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LC_ALL=C", "LANG=C"})
	runtime.KeepAlive(file)
	return err
}

// The child and its observer share this fixed argv. Interactive mode is needed
// to capture the native proposal before the first hook. EOF is confirmation in
// the admitted APK format, so the caller must retain the separate hook barrier.
func apkRemovalNativeArguments(selected string) ([]string, error) {
	if !validNativeProductPackageName(selected) {
		return nil, errors.New("APK removal child selected identity is invalid")
	}
	return []string{"/sbin/apk", "--no-network", "--interactive", "-v", "del", selected}, nil
}
