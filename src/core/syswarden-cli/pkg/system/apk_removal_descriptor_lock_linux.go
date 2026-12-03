//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type apkRemovalDescriptorLockObservation struct {
	Native       apkNativeProcess      `json:"native"`
	Descriptor   string                `json:"descriptor"`
	Lock         apkTransitionIdentity `json:"lock"`
	MountID      uint64                `json:"mount_id"`
	KernelDevice string                `json:"kernel_device"`
	InfoSHA256   string                `json:"info_sha256"`
}

// Interpret only descriptor-local kernel records after the caller binds the
// actual descriptor's complete file identity and independently obtained mount.
// Linux reports a superblock device in lock records, while Btrfs stat reports
// a subvolume device. Neither that display device nor parsing bytes alone
// authenticates a file. The retained native descriptor supplies that binding.
func parseAPKRemovalDescriptorFlock(raw []byte, pid int, inode, mount uint64) (string, error) {
	if pid <= 1 {
		return "", errors.New("APK live native lock owner is unbound")
	}
	return parseAPKRemovalDescriptorFlockOwner(raw, pid, inode, mount)
}

// The caller must independently retain the original process handle and OFD.
// An exited owner can be rendered as zero after reaping. Parsing that value
// alone is never authority to adopt an existing lock or an unrelated process.
func parseAPKRemovalRetainedFlock(raw []byte, originalPID int, exited bool, inode, mount uint64) (string, error) {
	if originalPID <= 1 {
		return "", errors.New("APK retained native lock owner is unbound")
	}
	device, err := parseAPKRemovalDescriptorFlockOwner(raw, originalPID, inode, mount)
	if err == nil || !exited {
		return device, err
	}
	return parseAPKRemovalDescriptorFlockOwner(raw, 0, inode, mount)
}

func parseAPKRemovalDescriptorFlockOwner(raw []byte, pid int, inode, mount uint64) (string, error) {
	refuse := errors.New("APK descriptor lacks its exact native exclusive whole-file flock")
	if (pid < 0 || pid == 1) || inode == 0 || mount == 0 || len(raw) == 0 || len(raw) > 4096 || bytes.ContainsAny(raw, "\x00\r") || raw[len(raw)-1] != '\n' {
		return "", refuse
	}
	fields := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || (key != "pos" && key != "flags" && key != "mnt_id" && key != "ino" && key != "lock") {
			return "", refuse
		}
		if _, exists := fields[key]; exists {
			return "", refuse
		}
		fields[key] = strings.TrimSpace(value)
	}
	if len(fields) != 5 || fields["pos"] != "0" || fields["ino"] != strconv.FormatUint(inode, 10) || fields["mnt_id"] != strconv.FormatUint(mount, 10) {
		return "", refuse
	}
	flags, err := strconv.ParseUint(fields["flags"], 8, 32)
	// The kernel fdinfo ABI retains O_LARGEFILE (0100000) on AMD64 even
	// though the userspace unix.O_LARGEFILE constant is zero there.
	allowed := uint64(unix.O_RDWR | unix.O_CLOEXEC | 0o100000 | unix.O_NOFOLLOW | unix.O_NONBLOCK)
	if err != nil || fields["flags"] != fmt.Sprintf("0%o", flags) || flags&uint64(unix.O_ACCMODE) != unix.O_RDWR || flags&unix.O_CLOEXEC == 0 || flags & ^allowed != 0 {
		return "", refuse
	}
	lock := strings.Fields(fields["lock"])
	if len(lock) != 8 || !strings.HasSuffix(lock[0], ":") || strings.Join(lock[1:5], " ") != "FLOCK ADVISORY WRITE "+strconv.Itoa(pid) || lock[6] != "0" || lock[7] != "EOF" {
		return "", refuse
	}
	ordinal := strings.TrimSuffix(lock[0], ":")
	number, err := strconv.ParseUint(ordinal, 10, 64)
	if err != nil || number == 0 || ordinal != strconv.FormatUint(number, 10) {
		return "", refuse
	}
	device := strings.Split(lock[5], ":")
	if len(device) != 3 || device[2] != strconv.FormatUint(inode, 10) {
		return "", refuse
	}
	major, e1 := strconv.ParseUint(device[0], 16, 32)
	minor, e2 := strconv.ParseUint(device[1], 16, 32)
	display := fmt.Sprintf("%02x:%02x", major, minor)
	if e1 != nil || e2 != nil || strings.Join(device[:2], ":") != display {
		return "", refuse
	}
	return display, nil
}

// Observe the exact live native lock descriptor without trusting /proc/locks
// device display as stat().Dev. The independent open must conflict with the
// native owner. This is a repeated point-in-time proof, not continuous custody,
// a complete changeset, or authorization to acknowledge a pre-commit barrier.
func observeAPKRemovalDescriptorFlock(ctx context.Context, host string, native apkNativeProcess, expected *apkDatabaseLockProposal) (_ apkRemovalDescriptorLockObservation, result error) {
	var empty apkRemovalDescriptorLockObservation
	if ctx == nil || expected == nil || native.PID <= 1 || native.PID == os.Getpid() || native.Start == 0 {
		return empty, errors.New("APK native descriptor observation lacks independent authority")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	current, err := observeAPKNativeProcess(ctx, native.PID)
	if err != nil || current != native {
		return empty, errors.Join(errors.New("APK native descriptor process changed"), err)
	}
	lock, err := openAPKDatabaseLock(ctx, host, expected, false)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	expectedInfo, err := lock.file.Stat()
	if err != nil {
		return empty, err
	}
	expectedStatus, ok := expectedInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return empty, errors.New("APK retained lock metadata is unavailable")
	}
	mount, err := openRCWireGuardMutexMount(lock.file)
	if err != nil {
		return empty, err
	}
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	anchor, err := proc.Open(".")
	if err != nil {
		return empty, err
	}
	var fs unix.Statfs_t
	fsErr := unix.Fstatfs(int(anchor.Fd()), &fs)
	closeErr := anchor.Close()
	if fsErr != nil || closeErr != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return empty, errors.Join(errors.New("APK descriptor proof requires kernel procfs"), fsErr, closeErr)
	}
	process, err := proc.OpenRoot(strconv.Itoa(native.PID))
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, process.Close()) }()
	directory, err := process.Open("fd")
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	entries, err := directory.ReadDir(257)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > 256 {
		return empty, errors.New("APK descriptor inventory exceeds its bound")
	}
	observation := empty
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		n, err := strconv.ParseUint(entry.Name(), 10, 31)
		if err != nil || strconv.FormatUint(n, 10) != entry.Name() || entry.Type()&os.ModeSymlink == 0 {
			return empty, errors.New("APK descriptor inventory is ambiguous")
		}
		var held unix.Stat_t
		if err := unix.Fstatat(int(directory.Fd()), entry.Name(), &held, 0); err != nil {
			return empty, err
		}
		if held.Dev != expected.Lock.Device || held.Ino != expected.Lock.Inode {
			continue
		}
		if observation.Descriptor != "" || !activationCroniePIDFileIdentity(held, expectedStatus) {
			return empty, errors.New("APK lock descriptor is duplicated or changed")
		}
		var statx unix.Statx_t
		if err := unix.Statx(int(directory.Fd()), entry.Name(), 0, unix.STATX_MNT_ID, &statx); err != nil {
			return empty, err
		}
		if statx.Mask&unix.STATX_MNT_ID == 0 || statx.Mnt_id != mount {
			return empty, errors.New("APK native lock descriptor mount differs")
		}
		raw, err := readBoundedFirewallRemovalProcFile(process, "fdinfo/"+entry.Name(), 4096)
		if err != nil {
			return empty, err
		}
		device, err := parseAPKRemovalDescriptorFlock(raw, native.PID, expected.Lock.Inode, mount)
		if err != nil {
			return empty, err
		}
		confirmed, err := readBoundedFirewallRemovalProcFile(process, "fdinfo/"+entry.Name(), 4096)
		if err != nil || !bytes.Equal(raw, confirmed) {
			return empty, errors.Join(errors.New("APK native lock record changed"), err)
		}
		if err := unix.Fstatat(int(directory.Fd()), entry.Name(), &held, 0); err != nil || !activationCroniePIDFileIdentity(held, expectedStatus) {
			return empty, errors.Join(errors.New("APK native lock descriptor changed"), err)
		}
		observation = apkRemovalDescriptorLockObservation{native, entry.Name(), expected.Lock, mount, device, apkTransitionDigest(raw)}
	}
	if observation.Descriptor == "" {
		return empty, errors.New("APK native process has no exact locked descriptor")
	}
	if err := lock.Revalidate(ctx); err != nil {
		return empty, err
	}
	if err := syscall.Flock(int(lock.file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		return empty, errors.Join(errors.New("APK native descriptor exclusion disappeared"), syscall.Flock(int(lock.file.Fd()), syscall.LOCK_UN))
	} else if !errors.Is(err, syscall.EWOULDBLOCK) {
		return empty, err
	}
	current, err = observeAPKNativeProcess(ctx, native.PID)
	if err != nil || current != native {
		return empty, errors.Join(errors.New("APK native descriptor process changed after observation"), err)
	}
	// Repeat the descriptor-local proof after the independent conflict and
	// process checks. A replacement mount alias or a released native lock must
	// not be hidden by the earlier inventory read.
	final, err := readBoundedFirewallRemovalProcFile(process, "fdinfo/"+observation.Descriptor, 4096)
	if err != nil || apkTransitionDigest(final) != observation.InfoSHA256 {
		return empty, errors.Join(errors.New("APK native lock changed before final observation"), err)
	}
	if _, err := parseAPKRemovalDescriptorFlock(final, native.PID, expected.Lock.Inode, mount); err != nil {
		return empty, err
	}
	var finalIdentity unix.Stat_t
	if err := unix.Fstatat(int(directory.Fd()), observation.Descriptor, &finalIdentity, 0); err != nil || !activationCroniePIDFileIdentity(finalIdentity, expectedStatus) {
		return empty, errors.Join(errors.New("APK final lock descriptor identity changed"), err)
	}
	var finalMount unix.Statx_t
	if err := unix.Statx(int(directory.Fd()), observation.Descriptor, 0, unix.STATX_MNT_ID, &finalMount); err != nil {
		return empty, err
	}
	if finalMount.Mask&unix.STATX_MNT_ID == 0 || finalMount.Mnt_id != mount {
		return empty, errors.New("APK final lock descriptor mount changed")
	}
	if err := lock.Revalidate(ctx); err != nil {
		return empty, err
	}
	return observation, ctx.Err()
}
