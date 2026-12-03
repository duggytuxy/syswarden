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
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type DEBHistoryRequest struct {
	BeforeRoot, BeforeSHA256 string
	AfterRoot, AfterSHA256   string
	PublicationLog           string
}

type debHistoryVolume struct {
	root   *os.File
	mount  string
	device uint64
	uuid   string
}

func debHistoryMount(line []string, root, dev string, backup bool) bool {
	sep := slices.Index(line, "-")
	if sep < 6 || len(line) != sep+4 || line[2] != dev || line[3] != "/" || line[4] != root || line[sep+1] != "ext4" {
		return false
	}
	if !backup {
		return true
	}
	opts := strings.Split(line[sep+3], ",")
	return slices.Contains(strings.Split(line[5], ","), "ro") && (slices.Contains(opts, "norecovery") || slices.Contains(opts, "noload"))
}

// Hash the actual read-only block device identified by the mounted superblock.
// A caller-supplied image pathname is never used to stand in for the mount.
func debHistoryOpenVolume(ctx context.Context, root, pin string) (_ debHistoryVolume, result error) {
	var out debHistoryVolume
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.ContainsAny(root, " \t\r\n\\") || (root == "/") != (pin == "") || pin != "" && !validSHA256(pin) {
		return out, errors.New("historical comparison requires two exact mounted backup roots and their independently verified image digests")
	}
	f, err := openDEBFinishOriginal(root)
	if err != nil {
		return out, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, f.Close())
		}
	}()
	var sx unix.Statx_t
	if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &sx); err != nil || sx.Mask&unix.STATX_MNT_ID == 0 {
		return out, errors.Join(errors.New("mount identity unavailable"), err)
	}
	st, err := f.Stat()
	if err != nil || !st.IsDir() {
		return out, errors.Join(errors.New("historical view is not a directory"), err)
	}
	dev := uint64(st.Sys().(*syscall.Stat_t).Dev)
	id := fmt.Sprintf("%d:%d", unix.Major(dev), unix.Minor(dev))
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &fs); err != nil || fs.Type != unix.EXT4_SUPER_MAGIC || pin != "" && fs.Flags&unix.ST_RDONLY == 0 {
		return out, errors.Join(errors.New("historical comparison requires ext4 and read-only backups"), err)
	}
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil || len(raw) > 8<<20 {
		return out, errors.Join(errors.New("cannot establish the exact historical mounts"), err)
	}
	matches := 0
	for line := range strings.Lines(string(raw)) {
		fields := strings.Fields(line)
		if debHistoryMount(fields, root, id, pin != "") && fields[0] == fmt.Sprint(sx.Mnt_id) {
			matches++
		}
	}
	if matches != 1 {
		return out, errors.New("historical backup must be the root of one read-only ext4 mount with journal replay disabled")
	}
	block, err := debHistoryBlock(dev)
	if err != nil {
		return out, err
	}
	defer block.Close()
	bs, err := block.Stat()
	if err != nil || bs.Mode()&os.ModeType != os.ModeDevice || uint64(bs.Sys().(*syscall.Stat_t).Rdev) != dev {
		return out, errors.Join(errors.New("historical mount and block device differ"), err)
	}
	var super [120]byte
	if _, err := block.ReadAt(super[:], 1024); err != nil {
		return out, err
	}
	if super[56] != 0x53 || super[57] != 0xef || bytes.Equal(super[104:120], make([]byte, 16)) {
		return out, errors.New("historical volume lacks an ext4 identity")
	}
	out = debHistoryVolume{f, root, dev, hex.EncodeToString(super[104:120])}
	if pin == "" {
		return out, nil
	}
	ro, err := unix.IoctlGetInt(int(block.Fd()), unix.BLKROGET)
	if err != nil || ro != 1 {
		return out, errors.Join(errors.New("backup block device must itself be read-only"), err)
	}
	size, err := unix.IoctlGetUint64(int(block.Fd()), unix.BLKGETSIZE64)
	if err != nil || size < 2048 || size > 1<<50 {
		return out, errors.Join(errors.New("unsupported backup device size"), err)
	}
	h := sha256.New()
	for pos := int64(0); pos < int64(size); {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		n := min(int64(size)-pos, 8<<20)
		count, err := io.CopyN(h, io.NewSectionReader(block, pos, n), n)
		if err != nil || count != n {
			return out, errors.Join(errors.New("incomplete backup image read"), err)
		}
		pos += count
	}
	if hex.EncodeToString(h.Sum(nil)) != pin {
		return out, errors.New("mounted backup differs from independently verified image digest")
	}
	return out, nil
}

// The sysfs device-number entry is normally a relative link into /sys/devices.
// Accept that link only inside the same sysfs mount. The resulting device name
// must open directly under /dev, without a symlink or child mount.
func debHistoryBlock(dev uint64) (*os.File, error) {
	sys, err := openDEBFinishOriginal("/sys")
	if err != nil {
		return nil, err
	}
	defer sys.Close()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(sys.Fd()), &fs); err != nil || fs.Type != unix.SYSFS_MAGIC {
		return nil, errors.Join(errors.New("historical comparison requires the kernel sysfs device inventory"), err)
	}
	name, err := debHistoryDeviceName(sys, dev)
	if err != nil {
		return nil, err
	}
	nodes, err := openDEBFinishOriginal("/dev")
	if err != nil {
		return nil, err
	}
	defer nodes.Close()
	how := unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV}
	fd, err := unix.Openat2(int(nodes.Fd()), name, &how)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), filepath.Join("/dev", name)), nil
}

func debHistoryDeviceName(sys *os.File, dev uint64) (string, error) {
	entry := fmt.Sprintf("dev/block/%d:%d/uevent", unix.Major(dev), unix.Minor(dev))
	how := unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV}
	fd, err := unix.Openat2(int(sys.Fd()), entry, &how)
	if err != nil {
		return "", err
	}
	event := os.NewFile(uintptr(fd), entry)
	defer event.Close()
	const maximum = 4096
	raw, err := io.ReadAll(io.LimitReader(event, maximum+1))
	if err != nil || len(raw) > maximum {
		return "", errors.Join(errors.New("unreadable or excessive kernel block device metadata"), err)
	}
	name := ""
	for line := range strings.Lines(string(raw)) {
		v, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "DEVNAME=")
		if !ok {
			continue
		}
		if name != "" || v == "" || strings.ContainsAny(v, "/\x00") || v == "." || v == ".." {
			return "", errors.New("ambiguous kernel block device name")
		}
		name = v
	}
	if name == "" {
		return "", errors.New("kernel block device name is absent")
	}
	return name, nil
}

// A negative lookup is evidence only beneath the original mounted root.
// RESOLVE_NO_XDEV also excludes bind mounts sharing its device number.
func (v debHistoryVolume) open(path string) (*os.File, error) {
	if v.root == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("historical view requires a canonical descendant")
	}
	relative := strings.TrimPrefix(path, "/")
	how := unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV}
	// Detect a crossed mount even when its target is absent.
	fd, lookupErr := unix.Openat2(int(v.root.Fd()), relative, &how)
	if lookupErr != nil && !errors.Is(lookupErr, unix.ENOENT) {
		return nil, lookupErr
	}
	var opened *os.File
	if lookupErr == nil {
		opened = os.NewFile(uintptr(fd), filepath.Join(v.mount, relative))
	}
	closeOnError := func(err error) (*os.File, error) {
		if opened != nil {
			err = errors.Join(err, opened.Close())
		}
		return nil, err
	}
	prefix := "."
	for _, part := range strings.Split(relative, "/") {
		parent := how
		parent.Flags |= unix.O_DIRECTORY
		fd, err := unix.Openat2(int(v.root.Fd()), prefix, &parent)
		if err != nil {
			return closeOnError(err)
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		err = errors.Join(err, unix.Close(fd))
		if err != nil || st.Uid != 0 || st.Gid != 0 || st.Mode&0022 != 0 {
			return closeOnError(errors.Join(errors.New("historical evidence parent requires protected root custody"), err))
		}
		prefix = filepath.Join(prefix, part)
	}
	return opened, lookupErr
}

func (v debHistoryVolume) file(path string, mode os.FileMode, limit int64) (debFinishFile, []byte, error) {
	var empty debFinishFile
	f, err := v.open(path)
	if err != nil {
		return empty, nil, err
	}
	defer f.Close()
	proof, err := inspectDEBFinishFile(f, mode, limit)
	if err != nil {
		return empty, nil, err
	}
	if proof.Generation.Device != v.device {
		return empty, nil, errors.New("historical file is on a different filesystem")
	}
	n, err := unix.Flistxattr(int(f.Fd()), nil)
	if err != nil || n != 0 {
		return empty, nil, errors.Join(errors.New("historical file has additional attributes"), err)
	}
	data, err := io.ReadAll(io.NewSectionReader(f, 0, proof.Bytes+1))
	if err != nil || int64(len(data)) != proof.Bytes || apkTransitionDigest(data) != proof.SHA256 {
		return empty, nil, errors.Join(errors.New("historical file changed while reading"), err)
	}
	reopened, err := v.open(path)
	if err != nil {
		return empty, nil, err
	}
	defer reopened.Close()
	named, err := reopened.Stat()
	held, sterr := f.Stat()
	if err != nil || sterr != nil || !os.SameFile(named, held) {
		return empty, nil, errors.Join(errors.New("historical name changed"), err, sterr)
	}
	return proof, data, nil
}

func (v debHistoryVolume) absent(path string) error {
	f, err := v.open(path)
	if f != nil {
		_ = f.Close()
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return errors.Join(fmt.Errorf("historical path must be absent: %s", path), err)
}

func debHistorySameOriginal(a, b debFinishFile) bool {
	a.Generation.Device = 0
	b.Generation.Device = 0
	return a == b
}

func (v debHistoryVolume) moduleInventory() error {
	for _, entry := range []struct {
		path string
		want []string
	}{{debHistoricalConfig, []string{"config.toml", "modules"}}, {debHistoricalModules, debHistoricalNames[1:7]}} {
		f, err := v.open(entry.path)
		if err != nil {
			return err
		}
		names, err := f.Readdirnames(len(entry.want) + 1)
		err = errors.Join(err, f.Close())
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		slices.Sort(names)
		if !slices.Equal(names, entry.want) {
			return errors.New("historical migration directory inventory differs")
		}
	}
	return nil
}
