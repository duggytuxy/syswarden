//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// This observation supplements the retained original directory descriptor. It
// never acquires a replacement flock or interprets a pathname as ownership.
func checkAPKRemovalProducerStoreLock(ctx context.Context, store *apkRemovalStore) (result error) {
	if store == nil {
		return errors.New("APK archival producer has no retained store")
	}
	if err := store.Revalidate(ctx); err != nil {
		return err
	}
	d := store.directories[3]
	info, err := d.file.Stat()
	if err != nil {
		return err
	}
	mount, err := openRCWireGuardMutexMount(d.file)
	if err != nil {
		return err
	}
	raw, err := readAPKRemovalProducerStoreLock(ctx, d.file)
	if err != nil {
		return err
	}
	if err := validateAPKRemovalProducerStoreLock(raw, os.Getpid(), apkRemovalHostIdentity(info).Inode, mount); err != nil {
		return err
	}
	return store.Revalidate(ctx)
}

// Authenticate every opened procfs component on the same retained kernel mount.
// A regular bind-mounted replacement can never supply the store lock proof.
func readAPKRemovalProducerStoreLock(ctx context.Context, store *os.File) (raw []byte, result error) {
	if ctx == nil || ctx.Err() != nil || store == nil {
		return nil, errors.New("APK archival store proof requires live descriptor custody")
	}
	base, err := os.OpenRoot("/proc")
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, base.Close())
		if result != nil {
			raw = nil
		}
	}()
	baseAnchor, err := base.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, baseAnchor.Close()) }()
	baseInfo, err := baseAnchor.Stat()
	if err != nil {
		return nil, err
	}
	mount, err := openRCWireGuardMutexMount(baseAnchor)
	if err != nil {
		return nil, err
	}
	processName := strconv.Itoa(os.Getpid())
	anchorInfo, err := base.Lstat(processName)
	if err != nil {
		return nil, err
	}
	anchor, err := base.OpenFile(processName, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, anchor.Close()) }()
	proc, err := base.OpenRoot(processName)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	parentInfo, err := proc.Lstat("fdinfo")
	if err != nil {
		return nil, err
	}
	parent, err := proc.OpenFile("fdinfo", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, parent.Close()) }()
	directory, err := proc.OpenRoot("fdinfo")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	name := strconv.FormatUint(uint64(store.Fd()), 10)
	leafInfo, err := directory.Lstat(name)
	if err != nil {
		return nil, err
	}
	leaf, err := directory.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, leaf.Close()) }()
	check := func() error {
		if err := checkAPKRemovalProducerProcEntry(ctx, base, baseAnchor, baseAnchor, ".", baseInfo, mount, true); err != nil {
			return err
		}
		if err := checkAPKRemovalProducerProcEntry(ctx, base, baseAnchor, anchor, processName, anchorInfo, mount, true); err != nil {
			return err
		}
		processRoot, err := proc.Stat(".")
		if err != nil || apkRemovalHostIdentity(processRoot) != apkRemovalHostIdentity(anchorInfo) {
			return errors.Join(errors.New("APK archival process root changed"), err)
		}
		if err := checkAPKRemovalProducerProcEntry(ctx, proc, anchor, parent, "fdinfo", parentInfo, mount, true); err != nil {
			return err
		}
		rooted, err := directory.Stat(".")
		if err != nil || apkRemovalHostIdentity(rooted) != apkRemovalHostIdentity(parentInfo) {
			return errors.Join(errors.New("APK archival fdinfo root changed"), err)
		}
		return checkAPKRemovalProducerProcEntry(ctx, directory, parent, leaf, name, leafInfo, mount, false)
	}
	read := func() ([]byte, error) {
		if err := check(); err != nil {
			return nil, err
		}
		if _, err := leaf.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		value, err := io.ReadAll(io.LimitReader(leaf, 4097))
		if err != nil || len(value) == 0 || len(value) > 4096 {
			return nil, errors.Join(errors.New("APK archival kernel lock proof exceeds its bound"), err)
		}
		return value, check()
	}
	raw, err = read()
	if err != nil {
		return nil, err
	}
	after, err := read()
	if err != nil || !bytes.Equal(raw, after) {
		return nil, errors.Join(errors.New("APK archival store kernel custody changed"), err)
	}
	return raw, nil
}

func checkAPKRemovalProducerProcEntry(ctx context.Context, root *os.Root, parent, file *os.File, name string, before os.FileInfo, mount uint64, directory bool) error {
	if ctx == nil || root == nil || parent == nil || file == nil || before == nil || mount == 0 || name == "" || filepath.Base(name) != name {
		return errors.New("APK archival procfs custody is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	held, heldErr := file.Stat()
	named, namedErr := root.Lstat(name)
	if heldErr != nil || namedErr != nil || apkRemovalHostIdentity(held) != apkRemovalHostIdentity(before) || apkRemovalHostIdentity(named) != apkRemovalHostIdentity(before) || (directory && !held.IsDir()) || (!directory && !held.Mode().IsRegular()) {
		return errors.Join(errors.New("APK archival procfs entry identity changed"), heldErr, namedErr)
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return errors.Join(errors.New("APK archival proof entry is not kernel procfs"), err)
	}
	heldMount, err := openRCWireGuardMutexMount(file)
	if err != nil || heldMount != mount {
		return errors.Join(errors.New("APK archival held procfs mount differs"), err)
	}
	var namedMount unix.Statx_t
	if err := unix.Statx(int(parent.Fd()), name, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID|unix.STATX_INO, &namedMount); err != nil || namedMount.Mask&(unix.STATX_MNT_ID|unix.STATX_INO) != unix.STATX_MNT_ID|unix.STATX_INO || namedMount.Mnt_id != mount || namedMount.Ino != apkRemovalHostIdentity(before).Inode {
		return errors.Join(errors.New("APK archival named procfs mount or inode differs"), err)
	}
	return ctx.Err()
}

func validateAPKRemovalProducerStoreLock(raw []byte, pid int, inode, mount uint64) error {
	refused := errors.New("APK archival producer requires its original exclusive store flock")
	if pid <= 1 || inode == 0 || mount == 0 || len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' || bytes.ContainsAny(raw, "\x00\r") {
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
	if err != nil || len(fields) != 5 || fields["pos"] != "0" || fields["ino"] != strconv.FormatUint(inode, 10) || fields["mnt_id"] != strconv.FormatUint(mount, 10) || fields["flags"] != fmt.Sprintf("0%o", flags) || flags & ^uint64(0o100000) != uint64(unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC) {
		return refused
	}
	lock := strings.Fields(fields["lock"])
	if len(lock) != 8 || !strings.HasSuffix(lock[0], ":") || strings.Join(lock[1:5], " ") != "FLOCK ADVISORY WRITE "+strconv.Itoa(pid) || lock[6] != "0" || lock[7] != "EOF" {
		return refused
	}
	ordinal := strings.TrimSuffix(lock[0], ":")
	n, err := strconv.ParseUint(ordinal, 10, 64)
	if err != nil || n == 0 || ordinal != strconv.FormatUint(n, 10) {
		return refused
	}
	device := strings.Split(lock[5], ":")
	if len(device) != 3 || device[2] != strconv.FormatUint(inode, 10) {
		return refused
	}
	major, e1 := strconv.ParseUint(device[0], 16, 32)
	minor, e2 := strconv.ParseUint(device[1], 16, 32)
	if e1 != nil || e2 != nil || strings.Join(device[:2], ":") != fmt.Sprintf("%02x:%02x", major, minor) {
		return refused
	}
	// The kernel lock display device can differ from stat.Dev on Btrfs. The
	// already retained descriptor, exact inode and independently read mount
	// supply the binding; this display string is not substituted for them.
	return nil
}

// Open only beneath a still-retained directory. Neither a fresh absolute path
// open nor another claimEmpty operation participates in archival publication.
func openAPKRemovalProducerChild(ctx context.Context, parent *pinnedServiceDirectory, name string, create bool) (_ *pinnedServiceDirectory, result error) {
	if ctx == nil || ctx.Err() != nil || parent == nil || parent.root == nil || parent.file == nil || name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return nil, errors.New("APK archival child requires exact retained parent custody")
	}
	if create {
		if err := parent.root.Mkdir(name, 0700); err != nil {
			return nil, err
		}
	}
	before, err := parent.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if before.Mode() != os.ModeDir|0700 || !serviceFileOwnedByCurrentUser(before) {
		return nil, errors.New("APK archival child directory is unsafe")
	}
	if create {
		if err := parent.sync(); err != nil {
			return nil, err
		}
	}
	root, err := parent.root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(parent.fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	d := &pinnedServiceDirectory{root: root, file: os.NewFile(uintptr(fd), "apk-archival-child"), fd: fd}
	defer func() {
		if result != nil {
			result = errors.Join(result, d.file.Close(), d.root.Close())
		}
	}()
	held, e1 := d.file.Stat()
	rooted, e2 := root.Stat(".")
	named, e3 := parent.root.Lstat(name)
	if e1 != nil || e2 != nil || e3 != nil || !os.SameFile(before, held) || !os.SameFile(held, rooted) || !os.SameFile(rooted, named) || held.Mode() != before.Mode() || named.Mode() != before.Mode() {
		return nil, errors.Join(errors.New("APK archival child changed during retained opening"), e1, e2, e3)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	return d, ctx.Err()
}

func duplicateAPKRemovalProducerDirectory(source *pinnedServiceDirectory) (_ *pinnedServiceDirectory, result error) {
	if source == nil || source.root == nil || source.file == nil {
		return nil, errors.New("APK archival directory custody is absent")
	}
	root, err := source.root.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	fd, err := unix.FcntlInt(source.file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	d := &pinnedServiceDirectory{root: root, file: os.NewFile(uintptr(fd), "apk-archival-parent-original-ofd"), fd: fd}
	defer func() {
		if result != nil {
			result = errors.Join(result, d.file.Close(), d.root.Close())
		}
	}()
	a, e1 := source.file.Stat()
	b, e2 := d.file.Stat()
	c, e3 := d.root.Stat(".")
	if e1 != nil || e2 != nil || e3 != nil || !os.SameFile(a, b) || !os.SameFile(b, c) {
		return nil, errors.Join(errors.New("APK archival retained parent changed"), e1, e2, e3)
	}
	return d, nil
}

func newAPKRemovalProducerJournal(ctx context.Context, parentPath string, parent *pinnedServiceDirectory, name string) (_ *apkRemovalKeeperJournal, result error) {
	p, err := duplicateAPKRemovalProducerDirectory(parent)
	if err != nil {
		return nil, err
	}
	j := &apkRemovalKeeperJournal{path: filepath.Join(parentPath, name), parent: p, leaves: map[string]apkRemovalKeeperJournalLeaf{}}
	defer func() {
		if result != nil {
			result = errors.Join(result, j.Close())
		}
	}()
	j.directory, err = openAPKRemovalProducerChild(ctx, parent, name, true)
	if err != nil {
		return nil, err
	}
	return j, j.checkDirectories(ctx)
}

func apkRemovalProducerDirectoryNames(d *pinnedServiceDirectory, expected map[string]bool) error {
	f, err := d.root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := f.Readdirnames(len(expected) + 1)
	closeErr := f.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) != len(expected) {
		return errors.Join(errors.New("APK archival producer inventory changed"), readErr, closeErr)
	}
	for _, name := range names {
		if !expected[name] {
			return errors.New("APK archival producer contains unrecognized debt")
		}
	}
	return nil
}

// All incomplete and failed writes remain named debt. No cleanup or retry can
// convert a pending file into a valid receipt or replace administrator bytes.
func (p *apkRemovalArchivalProducer) publish(ctx context.Context, name string, raw []byte) (result error) {
	if len(raw) == 0 || len(raw) > apkRemovalManagerReceiptLimit || (name != "intent.json" && name != "prepared.json") {
		return errors.New("APK archival producer receipt exceeds its fixed scope")
	}
	if err := p.check(ctx, false); err != nil {
		return err
	}
	d := p.metadata.directory
	pending := "." + name + ".pending"
	f, err := d.root.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	n, writeErr := f.Write(raw)
	if n != len(raw) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	result = errors.Join(writeErr, f.Chmod(0400), f.Sync(), f.Close())
	if result != nil {
		return result
	}
	if err := p.metadata.checkDirectories(ctx); err != nil {
		return err
	}
	if err := checkAPKRemovalProducerStoreLock(ctx, p.store); err != nil {
		return err
	}
	if err := unix.Renameat2(d.fd, pending, d.fd, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := errors.Join(d.sync(), p.metadata.checkDirectories(ctx)); err != nil {
		return err
	}
	if err := p.metadata.capture(name, apkTransitionDigest(raw), apkRemovalManagerReceiptLimit); err != nil {
		return err
	}
	return p.check(ctx, false)
}
