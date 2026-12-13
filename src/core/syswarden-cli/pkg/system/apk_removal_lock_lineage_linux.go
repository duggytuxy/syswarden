//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// holdAPKRemovalDescendantLock retains the original native OFD through the
// caller's original direct-child supervisor. The caller supplies its retained
// launch identities and original process handles; numeric PIDs never replace
// those handles. The caller serializes use and owns its supplied descriptors.
// This grants neither hook acknowledgment nor native mutation authority.
func holdAPKRemovalDescendantLock(ctx context.Context, host string, supervisor apkNativeProcess, supervisorHandle *os.File, native apkNativeProcess, nativeHandle *os.File, expected *apkDatabaseLockProposal) (kept *apkRemovalNativeLockCustody, result error) {
	if ctx == nil || ctx.Err() != nil || expected == nil || supervisor.PID <= 1 || native.PID <= 1 || supervisor.PID == native.PID || supervisor.ParentPID != os.Getpid() || native.ParentPID != supervisor.PID || supervisorHandle == nil || nativeHandle == nil {
		return nil, errors.New("APK outside lock custody requires the original supervisor and native child")
	}
	parent, err := duplicateAPKRemovalProcessHandle(ctx, supervisorHandle, supervisor)
	if err != nil {
		return nil, err
	}
	c := &apkRemovalNativeLockCustody{root: host}
	defer func() {
		result = errors.Join(result, parent.Close())
		if result != nil {
			result = errors.Join(result, c.Close())
			kept = nil
		}
	}()
	c.pidfd, err = duplicateAPKRemovalProcessHandle(ctx, nativeHandle, native)
	if err != nil {
		return nil, err
	}
	c.file, c.proof, err = retainAPKRemovalNativeLockHandle(ctx, host, native, expected, c.pidfd)
	if err != nil {
		return nil, err
	}
	c.named, err = openAPKDatabaseLock(ctx, host, expected, false)
	if err != nil {
		return nil, err
	}
	if _, err = c.Observe(ctx, false); err != nil {
		return nil, err
	}
	for _, pair := range []struct {
		handle  *os.File
		process apkNativeProcess
	}{{parent, supervisor}, {c.pidfd, native}} {
		if err = validateAPKRemovalProcessHandle(ctx, pair.handle, pair.process); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func duplicateAPKRemovalProcessHandle(ctx context.Context, original *os.File, expected apkNativeProcess) (_ *os.File, result error) {
	if original == nil || original.Fd() > 1<<31-1 {
		return nil, errors.New("APK original process handle is absent or closed")
	}
	fd, err := unix.FcntlInt(original.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	duplicate := os.NewFile(uintptr(fd), "apk-original-process-custody")
	if err = validateAPKRemovalProcessHandle(ctx, duplicate, expected); err != nil {
		return nil, errors.Join(err, duplicate.Close())
	}
	return duplicate, nil
}

func validateAPKRemovalProcessHandle(ctx context.Context, handle *os.File, expected apkNativeProcess) (result error) {
	if ctx == nil || handle == nil || handle.Fd() > 1<<31-1 || expected.PID <= 1 || expected.Start == 0 {
		return errors.New("APK original process binding is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	proc, err := os.OpenRoot("/proc/self")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	anchor, err := proc.Open(".")
	if err != nil {
		return err
	}
	var fs unix.Statfs_t
	fsErr := unix.Fstatfs(int(anchor.Fd()), &fs)
	closeErr := anchor.Close()
	if fsErr != nil || closeErr != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return errors.Join(errors.New("APK original process binding requires kernel procfs"), fsErr, closeErr)
	}
	read := func() error {
		raw, e := readBoundedFirewallRemovalProcFile(proc, "fdinfo/"+strconv.FormatUint(uint64(handle.Fd()), 10), 4096)
		if e != nil {
			return e
		}
		pid, e := parseAPKRemovalProcessHandleTarget(raw)
		if e != nil || pid != expected.PID {
			return errors.Join(errors.New("APK original process handle target differs"), e)
		}
		exited, e := apkRemovalLockOwnerExited(ctx, handle)
		if e != nil || exited {
			return errors.Join(errors.New("APK original process handle is no longer live"), e)
		}
		return nil
	}
	if err = read(); err != nil {
		return err
	}
	observed, err := observeAPKNativeProcess(ctx, expected.PID)
	if err != nil || observed != expected {
		return errors.Join(errors.New("APK original process generation or executable differs"), err)
	}
	if err = read(); err != nil {
		return err
	}
	return ctx.Err()
}

func parseAPKRemovalProcessHandleTarget(raw []byte) (int, error) {
	if len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' || strings.ContainsAny(string(raw), "\r\x00") {
		return 0, errors.New("APK process handle record is malformed")
	}
	pid, count := 0, 0
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "Pid:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "Pid:" {
			return 0, errors.New("APK process handle target is malformed")
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil || n <= 1 || n > 1<<31-1 || strconv.Itoa(n) != fields[1] {
			return 0, errors.New("APK process handle target is not an original live PID")
		}
		pid = n
		count++
	}
	if count != 1 {
		return 0, errors.New("APK process handle lacks one original live target")
	}
	return pid, nil
}
