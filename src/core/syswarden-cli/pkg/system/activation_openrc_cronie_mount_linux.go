//go:build linux

package system

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const activationCronieMountRowsLimit = 16384

type activationCroniePIDMountIDs struct {
	named, target uint64
}

func (original activationCroniePIDMountIDs) check(current activationCroniePIDMountIDs) error {
	if original.named == 0 || original.target == 0 || original != current {
		return errors.New("Cronie named or descriptor mount changed during observation")
	}
	return nil
}

type activationCronieMountRow struct {
	mountID uint64
	device  uint64
	row     string
}

// Keep the exact descriptor target and mount namespace without opening a
// read/write file description or acquiring a lock. O_PATH cannot prolong the
// daemon's FLOCK and closing it does not release this observer's POSIX locks.
// File identity still uses the full stat device, including a Btrfs subvolume's
// device. Only the lock-wire device comes from the exact mount's superblock.
// The caller owns process and descriptors and serializes all observation.
type activationCroniePIDMount struct {
	root, process                                           *os.Root
	descriptors                                             *os.File
	processFD, namespaceDirectory, namespace, anchor, named *os.File
	descriptor                                              string
	expected                                                syscall.Stat_t
	namespaceIdentity                                       unix.Stat_t
	binding                                                 activationCronieMountRow
	namedMountID, procMountID                               uint64
	closed                                                  bool
}

func captureActivationCroniePIDMount(root, process *os.Root, descriptors *os.File, descriptor string, expected *syscall.Stat_t) (_ *activationCroniePIDMount, result error) {
	number, err := strconv.ParseUint(descriptor, 10, 31)
	if root == nil || process == nil || descriptors == nil || descriptors.Fd() > 1<<31-1 || expected == nil || expected.Mode != unix.S_IFREG|0644 || expected.Nlink != 1 || expected.Ino == 0 || expected.Size <= 0 || expected.Size > 32 || err != nil || strconv.FormatUint(number, 10) != descriptor {
		return nil, errors.New("Cronie mount observation lacks an original descriptor")
	}
	m := &activationCroniePIDMount{root: root, process: process, descriptors: descriptors, descriptor: descriptor, expected: *expected}
	defer func() {
		if result != nil {
			result = errors.Join(result, m.Close())
		}
	}()
	m.processFD, err = process.Open(".")
	if err != nil {
		return nil, err
	}
	m.procMountID, err = activationCronieDescriptorMount(int(m.processFD.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(m.processFD.Fd()), "ns", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	m.namespaceDirectory = os.NewFile(uintptr(fd), "cronie-original-namespace-directory")
	if err := checkActivationCronieProcDirectory(m.processFD, "ns", m.namespaceDirectory, m.procMountID); err != nil {
		return nil, err
	}
	if err := checkActivationCronieProcLink(m.namespaceDirectory, "mnt", m.procMountID); err != nil {
		return nil, err
	}
	fd, err = unix.Openat(int(m.namespaceDirectory.Fd()), "mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	m.namespace = os.NewFile(uintptr(fd), "cronie-original-mount-namespace")
	var nsfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &nsfs); err != nil || nsfs.Type != unix.NSFS_MAGIC {
		return nil, errors.Join(errors.New("Cronie mount namespace is not a kernel namespace"), err)
	}
	nsType, err := unix.IoctlRetInt(fd, unix.NS_GET_NSTYPE)
	if err != nil || nsType != unix.CLONE_NEWNS {
		return nil, errors.Join(errors.New("Cronie namespace is not a mount namespace"), err)
	}
	if err := unix.Fstat(fd, &m.namespaceIdentity); err != nil {
		return nil, err
	}
	// Deliberately follow only the already authenticated procfs descriptor link.
	// O_PATH does not invoke the target's device or filesystem open operation.
	if err := checkActivationCronieProcDirectory(m.processFD, "fd", descriptors, m.procMountID); err != nil {
		return nil, err
	}
	if err := checkActivationCronieProcLink(descriptors, descriptor, m.procMountID); err != nil {
		return nil, err
	}
	fd, err = unix.Openat(int(descriptors.Fd()), descriptor, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	m.anchor = os.NewFile(uintptr(fd), "cronie-original-pidfile-path")
	mountID, err := activationCronieDescriptorMount(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return nil, err
	}
	m.binding.mountID = mountID
	m.named, err = root.OpenFile("run/crond.pid", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	m.namedMountID, err = activationCronieDescriptorMount(int(m.named.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return nil, err
	}
	if err := m.checkObjects(); err != nil {
		return nil, err
	}
	raw, err := readActivationCronieProcFile(process, "mountinfo", removalMountInfoLimit, m.procMountID)
	if err != nil {
		return nil, err
	}
	m.binding, err = parseActivationCronieMountRow(raw, mountID)
	if err != nil {
		return nil, err
	}
	if err := m.Revalidate(); err != nil {
		return nil, err
	}
	return m, nil
}

// The production caller first authenticates procfs. The At test entry point
// supplies one complete synthetic root. Both require mount continuity without
// a fixture flag: a mounted-over process directory or evidence leaf refuses.
func activationCronieRootMount(root *os.Root) (_ uint64, result error) {
	file, err := root.Open(".")
	if err != nil {
		return 0, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	return activationCronieDescriptorMount(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
}

func checkActivationCronieFileMount(file *os.File, original uint64) error {
	if file == nil || file.Fd() > 1<<31-1 || original == 0 {
		return errors.New("Cronie process evidence mount is unavailable")
	}
	id, err := activationCronieDescriptorMount(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || id != original {
		return errors.Join(errors.New("Cronie process evidence crosses its original mount"), err)
	}
	return nil
}

// Check the procfs magic-link itself without following its payload target.
// The target may correctly be in nsfs or another filesystem.
func checkActivationCronieProcLink(parent *os.File, name string, originalMount uint64) error {
	if parent == nil || parent.Fd() > 1<<31-1 {
		return errors.New("Cronie process link parent is unavailable")
	}
	var link unix.Stat_t
	if err := unix.Fstatat(int(parent.Fd()), name, &link, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	mount, err := activationCronieDescriptorMount(int(parent.Fd()), name, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || link.Mode&unix.S_IFMT != unix.S_IFLNK || mount != originalMount {
		return errors.Join(errors.New("Cronie process link crosses its original proc mount"), err)
	}
	return checkActivationCronieFileMount(parent, originalMount)
}

func checkActivationCronieProcDirectory(parent *os.File, name string, held *os.File, originalMount uint64) error {
	if parent == nil || held == nil || parent.Fd() > 1<<31-1 || held.Fd() > 1<<31-1 {
		return errors.New("Cronie process directory is unavailable")
	}
	var original, current unix.Stat_t
	if err := unix.Fstat(int(held.Fd()), &original); err != nil {
		return err
	}
	if err := unix.Fstatat(int(parent.Fd()), name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	mount, err := activationCronieDescriptorMount(int(parent.Fd()), name, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || original.Mode&unix.S_IFMT != unix.S_IFDIR || current.Mode&unix.S_IFMT != unix.S_IFDIR || original.Dev != current.Dev || original.Ino != current.Ino || mount != originalMount {
		return errors.Join(errors.New("Cronie process directory changed or crosses its original mount"), err)
	}
	return errors.Join(checkActivationCronieFileMount(parent, originalMount), checkActivationCronieFileMount(held, originalMount))
}

// Authenticate the same opened leaf that supplies the bytes. Checking a path
// before a separate generic read would allow a mounted-over evidence source.
func readActivationCronieProcFile(root *os.Root, relative string, maximum int64, mountID uint64) (_ []byte, result error) {
	valid := relative == "mountinfo" && maximum == removalMountInfoLimit
	if strings.HasPrefix(relative, "fdinfo/") && maximum == 4096 {
		number := strings.TrimPrefix(relative, "fdinfo/")
		value, err := strconv.ParseUint(number, 10, 31)
		valid = err == nil && strconv.FormatUint(value, 10) == number
	}
	if root == nil || !valid || mountID == 0 {
		return nil, errors.New("invalid Cronie bounded process evidence request")
	}
	before, err := root.Lstat(relative)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.Join(errors.New("Cronie process evidence is not a regular leaf"), err)
	}
	file, err := root.Open(relative)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errors.Join(errors.New("Cronie process evidence changed while opening"), err)
	}
	if err := checkActivationCronieFileMount(file, mountID); err != nil {
		return nil, err
	}
	content, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(content)) > maximum {
		return nil, errors.Join(errors.New("Cronie process evidence is unreadable or exceeds its bound"), err)
	}
	if err := checkActivationCronieFileMount(file, mountID); err != nil {
		return nil, err
	}
	current, err := root.OpenFile(relative, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, current.Close()) }()
	after, err := current.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(opened, after) {
		return nil, errors.Join(errors.New("Cronie process evidence changed during reading"), err)
	}
	if err := checkActivationCronieFileMount(current, mountID); err != nil {
		return nil, err
	}
	return content, nil
}

func activationCronieDescriptorMount(fd int, name string, flags int) (uint64, error) {
	var value unix.Statx_t
	if err := unix.Statx(fd, name, flags, unix.STATX_MNT_ID, &value); err != nil {
		return 0, err
	}
	return activationCronieMountID(value)
}

func activationCronieMountID(value unix.Statx_t) (uint64, error) {
	if value.Mask&unix.STATX_MNT_ID == 0 || value.Mnt_id == 0 || value.Mnt_id > 1<<31-1 {
		return 0, errors.New("Cronie descriptor mount identity is unavailable")
	}
	return value.Mnt_id, nil
}

func (m *activationCroniePIDMount) checkObjects() error {
	if m == nil || m.closed || m.root == nil || m.named == nil || m.anchor == nil || m.namespace == nil || m.namespaceDirectory == nil || m.processFD == nil || m.descriptors == nil || m.named.Fd() > 1<<31-1 || m.anchor.Fd() > 1<<31-1 || m.namespace.Fd() > 1<<31-1 || m.namespaceDirectory.Fd() > 1<<31-1 || m.processFD.Fd() > 1<<31-1 || m.descriptors.Fd() > 1<<31-1 {
		return errors.New("Cronie original mount observation is unavailable")
	}
	for _, file := range []*os.File{m.processFD, m.descriptors} {
		if err := checkActivationCronieFileMount(file, m.procMountID); err != nil {
			return err
		}
	}
	if err := checkActivationCronieProcDirectory(m.processFD, "ns", m.namespaceDirectory, m.procMountID); err != nil {
		return err
	}
	if err := checkActivationCronieProcDirectory(m.processFD, "fd", m.descriptors, m.procMountID); err != nil {
		return err
	}
	if err := checkActivationCronieProcLink(m.namespaceDirectory, "mnt", m.procMountID); err != nil {
		return err
	}
	if err := checkActivationCronieProcLink(m.descriptors, m.descriptor, m.procMountID); err != nil {
		return err
	}
	var held, named unix.Stat_t
	if err := unix.Fstat(int(m.namespace.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Fstatat(int(m.namespaceDirectory.Fd()), "mnt", &named, 0); err != nil {
		return err
	}
	for _, value := range []unix.Stat_t{held, named} {
		if value.Dev != m.namespaceIdentity.Dev || value.Ino != m.namespaceIdentity.Ino || value.Mode != m.namespaceIdentity.Mode {
			return errors.New("Cronie mount namespace changed during observation")
		}
	}
	if err := unix.Fstat(int(m.anchor.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Fstatat(int(m.descriptors.Fd()), m.descriptor, &named, 0); err != nil {
		return err
	}
	if !activationCroniePIDFileIdentity(held, &m.expected) || !activationCroniePIDFileIdentity(named, &m.expected) {
		return errors.New("Cronie original descriptor target changed during observation")
	}
	originalIDs := activationCroniePIDMountIDs{named: m.namedMountID, target: m.binding.mountID}
	for _, query := range []struct {
		fd    int
		name  string
		flags int
	}{
		{int(m.anchor.Fd()), "", unix.AT_EMPTY_PATH | unix.AT_SYMLINK_NOFOLLOW},
		{int(m.descriptors.Fd()), m.descriptor, 0},
	} {
		mountID, err := activationCronieDescriptorMount(query.fd, query.name, query.flags)
		if err != nil {
			return err
		}
		if err := originalIDs.check(activationCroniePIDMountIDs{named: m.namedMountID, target: mountID}); err != nil {
			return err
		}
	}
	// Reopen only O_PATH through the protected root. A same-inode bind mount
	// still changes the mount instance and must not inherit this observation.
	current, err := m.root.OpenFile("run/crond.pid", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	var namedErr error
	for _, file := range []*os.File{m.named, current} {
		var value unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &value); err != nil {
			namedErr = errors.Join(namedErr, err)
			continue
		}
		if !activationCroniePIDFileIdentity(value, &m.expected) {
			namedErr = errors.Join(namedErr, errors.New("Cronie named pidfile changed during observation"))
		}
		mountID, err := activationCronieDescriptorMount(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
		if err != nil {
			namedErr = errors.Join(namedErr, err)
		} else {
			namedErr = errors.Join(namedErr, originalIDs.check(activationCroniePIDMountIDs{named: mountID, target: m.binding.mountID}))
		}
	}
	return errors.Join(namedErr, current.Close())
}

func (m *activationCroniePIDMount) Revalidate() error {
	if err := m.checkObjects(); err != nil {
		return err
	}
	raw, err := readActivationCronieProcFile(m.process, "mountinfo", removalMountInfoLimit, m.procMountID)
	if err != nil {
		return err
	}
	binding, err := parseActivationCronieMountRow(raw, m.binding.mountID)
	if err != nil || binding != m.binding {
		return errors.Join(errors.New("Cronie original mount mapping changed during observation"), err)
	}
	return m.checkObjects()
}

func (m *activationCroniePIDMount) proof() string {
	return fmt.Sprintf("%d:%d:%d:%d:%d:%s", m.namespaceIdentity.Dev, m.namespaceIdentity.Ino, m.binding.mountID, m.namedMountID, m.procMountID, apkTransitionDigest([]byte(m.binding.row)))
}

func (m *activationCroniePIDMount) Close() error {
	if m == nil || m.closed {
		return nil
	}
	m.closed = true
	var result error
	for _, file := range []*os.File{m.named, m.anchor, m.namespace, m.namespaceDirectory, m.processFD} {
		if file != nil {
			result = errors.Join(result, file.Close())
		}
	}
	return result
}

// Linux mountinfo reports the mount superblock's decimal major:minor. Lock
// records report that same superblock device in hexadecimal. Btrfs stat.Dev
// instead identifies the subvolume; it must not be substituted for this row.
func parseActivationCronieMountRow(raw []byte, mountID uint64) (activationCronieMountRow, error) {
	var selected activationCronieMountRow
	if len(raw) == 0 || len(raw) > removalMountInfoLimit || raw[len(raw)-1] != '\n' || strings.ContainsAny(string(raw), "\x00\r\t") || mountID == 0 || mountID > 1<<31-1 {
		return selected, errors.New("Cronie mount table is empty, truncated or invalid")
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	if len(lines) > activationCronieMountRowsLimit {
		return selected, errors.New("Cronie mount inventory exceeds its bound")
	}
	seen := map[uint64]bool{}
	decimal := func(value string, bits int) (uint64, error) {
		n, err := strconv.ParseUint(value, 10, bits)
		if err != nil || strconv.FormatUint(n, 10) != value {
			return 0, errors.New("Cronie mount table has a noncanonical number")
		}
		return n, nil
	}
	for _, line := range lines {
		fields := strings.Split(line, " ")
		separator := -1
		for i, field := range fields {
			if field == "" {
				return selected, errors.New("Cronie mount table has an empty field")
			}
			// Only the first prefix separator is syntax. A mount source may
			// itself be the literal "-" in the three-field suffix.
			if field == "-" && separator < 0 {
				separator = i
			}
		}
		if len(fields) < 10 || separator < 6 || separator+4 != len(fields) {
			return selected, errors.New("Cronie mount table row is malformed")
		}
		id, err := decimal(fields[0], 31)
		if err != nil || id == 0 || seen[id] {
			return selected, errors.Join(errors.New("Cronie mount ID is missing or duplicated"), err)
		}
		seen[id] = true
		parent, err := decimal(fields[1], 31)
		if err != nil || parent == 0 {
			return selected, errors.Join(errors.New("Cronie mount parent ID is invalid"), err)
		}
		device := strings.Split(fields[2], ":")
		if len(device) != 2 {
			return selected, errors.New("Cronie mount device is malformed")
		}
		major, majorErr := decimal(device[0], 64)
		minor, minorErr := decimal(device[1], 64)
		if majorErr != nil || minorErr != nil || major > 1<<32-1 || minor > 1<<32-1 {
			return selected, errors.Join(errors.New("Cronie mount device exceeds its component range"), majorErr, minorErr)
		}
		if _, err := decodeMountInfoPath(fields[3]); err != nil {
			return selected, err
		}
		if _, err := decodeMountInfoPath(fields[4]); err != nil {
			return selected, err
		}
		if id == mountID {
			selected = activationCronieMountRow{id, unix.Mkdev(uint32(major), uint32(minor)), line}
		}
	}
	if selected.mountID == 0 {
		return selected, errors.New("Cronie original descriptor mount is detached or absent")
	}
	return selected, nil
}
