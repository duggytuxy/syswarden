//go:build linux

package system

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const activationCronieDescriptorLimit = 256

// The caller has authenticated this live Cronie generation and its installed
// executable inode. Retain only an O_PATH reference to its descriptor target;
// never open it for reading/writing or attempt a lock. The outer observer repeats the
// entire proof, including the process generation, before accepting it.
func observeActivationCroniePIDFile(r *nativeOpenRCRead, process *os.Root, pid string) (result error) {
	wire, err := r.file("run/crond.pid", 32)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	proof := r.proofs["run/crond.pid"]
	if string(wire) != pid+"\n" || proof.identity.Mode().Perm() != 0644 {
		return errors.New("Cronie daemon pidfile differs from the authenticated provider")
	}
	expected, ok := proof.identity.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("Cronie daemon pidfile metadata is unavailable")
	}
	before, err := process.Lstat("fd")
	if err != nil || !r.trusted(before, true, false) {
		return errors.New("Cronie descriptor directory is unavailable or foreign")
	}
	descriptors, err := process.OpenRoot("fd")
	if err != nil {
		return err
	}
	defer func() { _ = descriptors.Close() }()
	directory, err := descriptors.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	opened, err := directory.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return errors.New("Cronie descriptor directory changed while opening")
	}
	entries, err := directory.ReadDir(activationCronieDescriptorLimit + 1)
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > activationCronieDescriptorLimit {
		return errors.New("Cronie descriptor inventory is unreadable or exceeds its bound")
	}
	lockProof := ""
	var mount *activationCroniePIDMount
	defer func() { result = errors.Join(result, mount.Close()) }()
	for _, entry := range entries {
		number, err := strconv.ParseUint(entry.Name(), 10, 31)
		if err != nil || strconv.FormatUint(number, 10) != entry.Name() || entry.Type()&os.ModeSymlink == 0 {
			return errors.New("Cronie descriptor inventory is ambiguous")
		}
		var held unix.Stat_t
		if err := unix.Fstatat(int(directory.Fd()), entry.Name(), &held, 0); err != nil {
			return errors.New("Cronie descriptor identity changed during observation")
		}
		if held.Dev != expected.Dev || held.Ino != expected.Ino {
			continue
		}
		if lockProof != "" || !activationCroniePIDFileIdentity(held, expected) {
			return errors.New("Cronie daemon pidfile descriptor is ambiguous or changed")
		}
		mount, err = captureActivationCroniePIDMount(r.root, process, directory, entry.Name(), expected)
		if err != nil {
			return err
		}
		info, err := readActivationCronieProcFile(process, "fdinfo/"+entry.Name(), 4096, mount.procMountID)
		if err != nil {
			return err
		}
		lock, err := activationCroniePIDFileLock(string(info), pid, expected, mount.binding)
		if err != nil {
			return err
		}
		if err := mount.Revalidate(); err != nil {
			return err
		}
		confirmed, err := readActivationCronieProcFile(process, "fdinfo/"+entry.Name(), 4096, mount.procMountID)
		if err != nil {
			return err
		}
		again, err := activationCroniePIDFileLock(string(confirmed), pid, expected, mount.binding)
		if err != nil || lock != again {
			return errors.New("Cronie daemon pidfile lock changed during observation")
		}
		if err := unix.Fstatat(int(directory.Fd()), entry.Name(), &held, 0); err != nil || !activationCroniePIDFileIdentity(held, expected) {
			return errors.New("Cronie daemon pidfile descriptor changed during observation")
		}
		if err := mount.Revalidate(); err != nil {
			return err
		}
		lockProof = entry.Name() + ":" + lock + ":mount:" + mount.proof()
	}
	if lockProof == "" {
		return errors.New("Cronie does not hold the protected daemon pidfile inode")
	}
	after, err := process.Lstat("fd")
	if err != nil || !os.SameFile(before, after) || !r.trusted(after, true, false) {
		return errors.New("Cronie descriptor directory changed during observation")
	}
	confirmed, err := r.file("run/crond.pid", 32)
	if err != nil || string(confirmed) != string(wire) || !sameWireGuardDefinitionIdentity(proof.identity, r.proofs["run/crond.pid"].identity) {
		return errors.New("Cronie daemon pidfile changed during observation")
	}
	if err := mount.Revalidate(); err != nil {
		return err
	}
	r.proofs["cronie-daemon-pid-lock"] = nativeOpenRCProof{content: lockProof}
	return nil
}

func activationCroniePIDFileIdentity(actual unix.Stat_t, expected *syscall.Stat_t) bool {
	return actual.Dev == expected.Dev && actual.Ino == expected.Ino && actual.Mode == expected.Mode &&
		actual.Uid == expected.Uid && actual.Gid == expected.Gid && actual.Nlink == expected.Nlink && actual.Size == expected.Size &&
		actual.Mtim.Sec == expected.Mtim.Sec && actual.Mtim.Nsec == expected.Mtim.Nsec &&
		actual.Ctim.Sec == expected.Ctim.Sec && actual.Ctim.Nsec == expected.Ctim.Nsec
}

// fdinfo is supplied by the already verified kernel procfs. Accept exactly one
// exclusive whole-file FLOCK held by this PID on this inode. The local lock
// display ordinal is not authority and is omitted from the stable proof.
func activationCroniePIDFileLock(wire, pid string, expected *syscall.Stat_t, mount activationCronieMountRow) (string, error) {
	if expected == nil || mount.mountID == 0 || mount.row == "" || len(wire) == 0 || len(wire) > 4096 || !strings.HasSuffix(wire, "\n") || strings.ContainsAny(wire, "\x00\r") {
		return "", errors.New("Cronie descriptor lacks an independently bound mount")
	}
	inode := strconv.FormatUint(expected.Ino, 10)
	device := fmt.Sprintf("%02x:%02x:%s", unix.Major(mount.device), unix.Minor(mount.device), inode)
	seenInode, seenMount, seenLock := false, false, false
	for _, line := range strings.Split(wire, "\n") {
		if strings.HasPrefix(line, "mnt_id:") {
			if seenMount || strings.TrimSpace(strings.TrimPrefix(line, "mnt_id:")) != strconv.FormatUint(mount.mountID, 10) {
				return "", errors.New("Cronie descriptor mount record is ambiguous or foreign")
			}
			seenMount = true
		}
		if strings.HasPrefix(line, "ino:") {
			if seenInode || strings.TrimSpace(strings.TrimPrefix(line, "ino:")) != inode {
				return "", errors.New("Cronie descriptor inode record is ambiguous or foreign")
			}
			seenInode = true
		}
		if !strings.HasPrefix(line, "lock:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "lock:"))
		if seenLock || len(fields) != 8 || !strings.HasSuffix(fields[0], ":") {
			return "", errors.New("Cronie descriptor lock record is ambiguous")
		}
		ordinal := strings.TrimSuffix(fields[0], ":")
		number, err := strconv.ParseUint(ordinal, 10, 64)
		if err != nil || number == 0 || strconv.FormatUint(number, 10) != ordinal ||
			strings.Join(fields[1:], " ") != "FLOCK ADVISORY WRITE "+pid+" "+device+" 0 EOF" {
			return "", errors.New("Cronie descriptor does not hold the authenticated exclusive pidfile lock")
		}
		seenLock = true
	}
	if !seenInode || !seenMount || !seenLock {
		return "", errors.New("Cronie descriptor lacks its inode, mount or exclusive lock record")
	}
	return "FLOCK:ADVISORY:WRITE:" + pid + ":" + device + ":0:EOF", nil
}
