//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// This observation binds the independently approved process pair, existing
// native lock and sealed original bytes at pre-commit time. It does not expose
// APK's solver changeset or establish continuous exclusion after returning.
// An authenticated caller, hook inventory, complete host-state contract and
// interruption recovery are still required before installed CLI dispatch.
type apkRemovalPreCommitObservation struct {
	Native         apkNativeProcess                    `json:"native"`
	Supervisor     apkNativeProcess                    `json:"supervisor"`
	Lock           apkTransitionIdentity               `json:"lock"`
	DescriptorLock apkRemovalDescriptorLockObservation `json:"descriptor_lock"`
	WorldSHA256    string                              `json:"world_sha256"`
	DatabaseSHA256 string                              `json:"database_sha256"`
}

// All entries are bounded and parsed as kernel records. A blocked request is
// not a held lock. A lock on the expected inode must be exactly one native
// whole-file exclusive flock, rather than a POSIX lock or another process.
func attestAPKRemovalNativeFlock(raw []byte, pid int, identity apkTransitionIdentity) error {
	if pid <= 1 || identity.Inode == 0 || len(raw) > 1<<20 || bytes.IndexByte(raw, 0) >= 0 {
		return errors.New("APK removal lock observation is invalid")
	}
	want := fmt.Sprintf("%02x:%02x:%d", unix.Major(identity.Device), unix.Minor(identity.Device), identity.Inode)
	found := 0
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasSuffix(fields[0], ":") {
			return errors.New("APK removal kernel lock record is malformed")
		}
		if _, err := strconv.ParseUint(strings.TrimSuffix(fields[0], ":"), 10, 64); err != nil {
			return err
		}
		blocked := fields[1] == "->"
		if blocked {
			fields = append(fields[:1:1], fields[2:]...)
		}
		if len(fields) != 8 {
			return errors.New("APK removal kernel lock record has unexpected fields")
		}
		if fields[5] != want || blocked {
			continue
		}
		if fields[1] != "FLOCK" || fields[2] != "ADVISORY" || fields[3] != "WRITE" ||
			fields[4] != strconv.Itoa(pid) || fields[6] != "0" || fields[7] != "EOF" {
			return errors.New("APK removal native database lock is not held exclusively by the expected process")
		}
		found++
	}
	if found != 1 {
		return errors.New("APK removal native database flock is absent or ambiguous")
	}
	return nil
}

func observeAPKRemovalPreCommit(ctx context.Context, host string, snapshot *os.File, digest string, binding apkRemovalSnapshotBinding, supervisor, native apkNativeProcess, expectedLock *apkDatabaseLockProposal) (_ apkRemovalPreCommitObservation, result error) {
	var empty apkRemovalPreCommitObservation
	if ctx == nil || expectedLock == nil || supervisor.PID != binding.PID || supervisor.Start != binding.StartTicks ||
		native.PID <= 1 || native.PID == supervisor.PID || native.ParentPID != supervisor.PID || native.Start == 0 ||
		supervisor.Executable.SHA256 != binding.CLISHA256 {
		return empty, errors.New("APK removal pre-commit lacks independent process and lock bindings")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	original, err := readAPKRemovalOriginalSnapshot(snapshot, digest, binding)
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
	err = unix.Fstatfs(int(anchor.Fd()), &fs)
	if closeErr := anchor.Close(); err != nil || closeErr != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return empty, errors.Join(errors.New("APK removal requires kernel process observations"), err, closeErr)
	}
	boot, err := readBoundedFirewallRemovalProcFile(proc, "sys/kernel/random/boot_id", 64)
	if err != nil || strings.TrimSpace(string(boot)) != binding.BootID {
		return empty, errors.Join(errors.New("APK removal original boot identity changed"), err)
	}
	lock, err := openAPKDatabaseLock(ctx, host, expectedLock, false)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	var descriptor apkRemovalDescriptorLockObservation
	check := func() error {
		for _, expected := range []apkNativeProcess{supervisor, native} {
			current, err := observeAPKNativeProcess(ctx, expected.PID)
			if err != nil || current != expected {
				return errors.Join(errors.New("APK removal pre-commit process identity changed"), err)
			}
		}
		if err := lock.Revalidate(ctx); err != nil {
			return err
		}
		current, err := observeAPKRemovalDescriptorFlock(ctx, host, native, expectedLock)
		if err != nil {
			return err
		}
		if descriptor.Descriptor != "" && descriptor != current {
			return errors.New("APK removal pre-commit native descriptor changed")
		}
		descriptor = current
		return ctx.Err()
	}
	if err := check(); err != nil {
		return empty, err
	}
	_, world, err := apkLauncherReadFile(ctx, lock.root, "etc/apk/world", apkRemovalSnapshotWorldLimit, 0, true)
	if err != nil || !bytes.Equal(world, original.World) {
		return empty, errors.Join(errors.New("APK removal pre-commit world differs from the original"), err)
	}
	_, database, err := apkLauncherReadFile(ctx, lock.root, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, 0, true)
	if err != nil || !bytes.Equal(database, original.Database) {
		return empty, errors.Join(errors.New("APK removal pre-commit database differs from the original"), err)
	}
	if err := check(); err != nil {
		return empty, err
	}
	return apkRemovalPreCommitObservation{Native: native, Supervisor: supervisor, Lock: expectedLock.Lock, DescriptorLock: descriptor, WorldSHA256: apkTransitionDigest(world), DatabaseSHA256: apkTransitionDigest(database)}, ctx.Err()
}
