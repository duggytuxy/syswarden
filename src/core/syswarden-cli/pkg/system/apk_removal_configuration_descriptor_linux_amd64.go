//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// This directory role is distinct from the native database's O_RDWR role.
// Reuse the protected kernel fdinfo reader, never relax its native parser.
func observeAPKRemovalConfigurationReference(ctx context.Context, file *os.File, expected apkTransitionIdentity, keeperPID int) (uint64, error) {
	if ctx == nil || file == nil || ctx.Err() != nil || keeperPID <= 1 {
		return 0, errors.New("APK configuration reference lacks its original live keeper")
	}
	before, err := file.Stat()
	if err != nil {
		return 0, err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.IsDir() || st.Uid != 0 || st.Gid != 0 || st.Mode&0022 != 0 || apkTransitionStat(st) != expected {
		return 0, errors.New("APK configuration reference has different directory metadata")
	}
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	fdflags, fdErr := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
	allowed := unix.O_DIRECTORY | unix.O_NOFOLLOW | 0o100000
	if err != nil || fdErr != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || flags & ^allowed != 0 || fdflags != unix.FD_CLOEXEC {
		return 0, errors.Join(errors.New("APK configuration reference is not close-on-exec read-only directory custody"), err, fdErr)
	}
	mount, err := apkRemovalConfigurationLockMount(file, expected.Device)
	if err != nil {
		return 0, err
	}
	raw, err := readAPKRemovalProducerStoreLock(ctx, file)
	if err != nil {
		return 0, err
	}
	if err := parseAPKRemovalConfigurationFlock(raw, keeperPID, mount.device, expected.Inode, mount.mountID, flags); err != nil {
		return 0, err
	}
	after, err := file.Stat()
	if err != nil {
		return 0, err
	}
	afterFlags, flagErr := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	afterFDFlags, fdFlagErr := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
	afterStat, ok := after.Sys().(*syscall.Stat_t)
	if !ok || apkTransitionStat(afterStat) != expected || afterFlags != flags || afterFDFlags != fdflags || flagErr != nil || fdFlagErr != nil {
		return 0, errors.Join(errors.New("APK configuration reference changed during kernel observation"), flagErr, fdFlagErr)
	}
	confirmed, err := apkRemovalConfigurationLockMount(file, expected.Device)
	if err != nil || confirmed != mount {
		return 0, errors.Join(errors.New("APK configuration descriptor mount changed during kernel observation"), err)
	}
	return mount.mountID, ctx.Err()
}

// A Btrfs inode's stat device identifies its subvolume. The kernel lock
// reports the superblock device from the original descriptor's mountinfo row.
// File metadata and mount identity remain independent parts of the proof.
func apkRemovalConfigurationLockMount(file *os.File, statDevice uint64) (activationCronieMountRow, error) {
	var result activationCronieMountRow
	mount, err := openRCWireGuardMutexMount(file)
	if err != nil {
		return result, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil {
		return result, err
	}
	if fs.Type != unix.BTRFS_SUPER_MAGIC {
		return activationCronieMountRow{mountID: mount, device: statDevice}, nil
	}
	raw, err := readAPKRemovalKeeperStopProc(os.Getpid(), "mountinfo", removalMountInfoLimit)
	if err != nil {
		return result, err
	}
	return parseActivationCronieMountRow(raw, mount)
}

func parseAPKRemovalConfigurationFlock(raw []byte, pid int, lockDevice, inode, mount uint64, fileFlags int) error {
	refused := errors.New("APK configuration reference lacks its original exclusive directory flock")
	allowed := unix.O_DIRECTORY | unix.O_NOFOLLOW | 0o100000
	if pid <= 1 || inode == 0 || mount == 0 || fileFlags < 0 || fileFlags & ^allowed != 0 || len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' || bytes.ContainsAny(raw, "\x00\r") {
		return refused
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || (key != "pos" && key != "flags" && key != "mnt_id" && key != "ino" && key != "lock") {
			return refused
		}
		if _, exists := fields[key]; exists {
			return refused
		}
		fields[key] = strings.TrimSpace(value)
	}
	flags, err := strconv.ParseUint(fields["flags"], 8, 32)
	if err != nil || len(fields) != 5 || fields["pos"] != "0" || fields["ino"] != strconv.FormatUint(inode, 10) || fields["mnt_id"] != strconv.FormatUint(mount, 10) || fields["flags"] != fmt.Sprintf("0%o", flags) || flags != uint64(fileFlags)|unix.O_CLOEXEC {
		return refused
	}
	lock := strings.Fields(fields["lock"])
	if len(lock) != 8 || !strings.HasSuffix(lock[0], ":") || strings.Join(lock[1:5], " ") != "FLOCK ADVISORY WRITE "+strconv.Itoa(pid) || lock[6] != "0" || lock[7] != "EOF" {
		return refused
	}
	ordinal := strings.TrimSuffix(lock[0], ":")
	number, err := strconv.ParseUint(ordinal, 10, 64)
	if err != nil || number == 0 || ordinal != strconv.FormatUint(number, 10) {
		return refused
	}
	device := strings.Split(lock[5], ":")
	if len(device) != 3 || device[2] != strconv.FormatUint(inode, 10) {
		return refused
	}
	major, e1 := strconv.ParseUint(device[0], 16, 32)
	minor, e2 := strconv.ParseUint(device[1], 16, 32)
	if e1 != nil || e2 != nil || major != uint64(unix.Major(lockDevice)) || minor != uint64(unix.Minor(lockDevice)) || strings.Join(device[:2], ":") != fmt.Sprintf("%02x:%02x", major, minor) {
		return refused
	}
	return nil
}
