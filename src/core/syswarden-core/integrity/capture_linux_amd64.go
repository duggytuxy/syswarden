package integrity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	MaxFiles      = 32
	MaxFileBytes  = 1 << 20
	MaxTotalBytes = 8 << 20

	maxPathBytes    = 512
	maxDepth        = 16
	maxAttrs        = 64
	maxAttrNames    = 8 << 10
	maxAttrValues   = 64 << 10
	maxTotalAttrs   = 256 << 10
	attributeDomain = "syswarden/integrity/xattrs/v1\x00"
)

// Capture errors deliberately omit paths, payloads, attribute names and values.
var (
	ErrCaptureScope       = errors.New("invalid integrity root or file selection")
	ErrCaptureUnavailable = errors.New("integrity observation unavailable")
	ErrCaptureLimit       = errors.New("integrity observation budget exceeded")
	ErrCaptureChanged     = errors.New("integrity selection changed during observation")
)

// Root identifies the supplied directory, independently of any path to it.
type Root struct {
	Device string `json:"device"`
	Inode  string `json:"inode"`
	UID    string `json:"uid"`
	GID    string `json:"gid"`
	Mode   string `json:"mode"`
}

// File records observed bytes and metadata, without asserting approval.
type File struct {
	Path         string `json:"path"`
	Device       string `json:"device"`
	Inode        string `json:"inode"`
	UID          string `json:"uid"`
	GID          string `json:"gid"`
	Mode         string `json:"mode"`
	Size         string `json:"size"`
	SHA256       string `json:"sha256"`
	XAttrsSHA256 string `json:"xattrs_sha256"`
}

func validatePaths(paths []string) bool {
	if len(paths) == 0 || len(paths) > MaxFiles {
		return false
	}
	seen := make(map[string]bool, len(paths))
	var previous string
	for _, name := range paths {
		if len(name) == 0 || len(name) > maxPathBytes || name <= previous || strings.Count(name, "/") >= maxDepth {
			return false
		}
		start := 0
		for j := 0; j <= len(name); j++ {
			if j == len(name) || name[j] == '/' {
				if j == start || j-start > 255 || name[start] == '-' || name[j-1] == '.' || seen[name[:j]] {
					return false
				}
				start = j + 1
				continue
			}
			b := name[j]
			if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '.' || b == '_' || b == '-') {
				return false
			}
		}
		previous = name
		seen[name] = true
	}
	return true
}

func captureIdentity(st unix.Stat_t) Root {
	return Root{Device: strconv.FormatUint(st.Dev, 10), Inode: strconv.FormatUint(st.Ino, 10),
		UID: strconv.FormatUint(uint64(st.Uid), 10), GID: strconv.FormatUint(uint64(st.Gid), 10),
		Mode: strconv.FormatUint(uint64(st.Mode&07777), 10)}
}

func duplicateRoot(root *os.File) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	if root == nil {
		return -1, st, ErrCaptureScope
	}
	raw, err := root.SyscallConn()
	if err != nil {
		return -1, st, ErrCaptureScope
	}
	fd := -1
	var dupErr error
	err = raw.Control(func(src uintptr) { fd, dupErr = unix.FcntlInt(src, unix.F_DUPFD_CLOEXEC, 0) })
	if dupErr != nil || fd < 0 {
		return -1, st, ErrCaptureScope
	}
	var fs unix.Statfs_t
	if err != nil || unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Ino == 0 || st.Nlink == 0 ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type == unix.PROC_SUPER_MAGIC || fs.Type == unix.SYSFS_MAGIC {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, ErrCaptureScope
	}
	return fd, st, nil
}

// InspectRoot allows the operator to pin the approved directory independent of
// capture. Provisioning must establish trust in the supplied directory and its
// local filesystem. This operation neither resolves nor approves a pathname.
func InspectRoot(root *os.File) (Root, error) {
	fd, st, err := duplicateRoot(root)
	if err != nil {
		return Root{}, err
	}
	if unix.Close(fd) != nil {
		return Root{}, ErrCaptureUnavailable
	}
	return captureIdentity(st), nil
}

type capturePin struct {
	name string
	fd   int
	st   unix.Stat_t
}

func openCapturePath(dir int, name string) (int, error) {
	return unix.Openat2(dir, name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
}

func sameCapture(fd int, want unix.Stat_t) bool {
	var got unix.Stat_t
	return unix.Fstat(fd, &got) == nil && sameCaptureMetadata(got, want)
}

func sameCaptureMetadata(got, want unix.Stat_t) bool {
	return got.Dev == want.Dev && got.Ino == want.Ino && got.Nlink == want.Nlink &&
		got.Mode == want.Mode && got.Uid == want.Uid && got.Gid == want.Gid && got.Size == want.Size &&
		got.Mtim == want.Mtim && got.Ctim == want.Ctim
}

func (p capturePin) bound(dir int) bool {
	fd, err := openCapturePath(dir, p.name)
	if p.fd < 0 && err == unix.ENOENT {
		return true
	}
	if err != nil {
		return false
	}
	ok := p.fd >= 0 && sameCapture(fd, p.st) && sameCapture(p.fd, p.st)
	return unix.Close(fd) == nil && ok
}

// A pinned leaf can still resolve after its parent chain changes. Check
// the approved root and just this path's ancestors before each read, even
// on the second pass. Keep the final checks across the whole selection.
func (p capturePin) boundPath(dir int, base unix.Stat_t, parents []capturePin) bool {
	if !sameCapture(dir, base) {
		return false
	}
	for i := range parents {
		parent := &parents[i]
		suffix, ok := strings.CutPrefix(p.name, parent.name)
		if ok && strings.HasPrefix(suffix, "/") && !parent.bound(dir) {
			return false
		}
	}
	return p.bound(dir)
}

// Pin the full selection before any readable open. Rehash every file and
// recheck every binding after the last read. Any detected change invalidates
// the entire observation. The reads do not constitute an atomic snapshot.
func capture(ctx context.Context, root *os.File, paths []string, expected Root) (Root, []File, error) {
	return captureFiles(ctx, root, paths, expected, readCapture)
}

type captureReader func(context.Context, int, capturePin, *int) (File, error)

// A shared parent appears once, before its children, in the order
// imposed by the validated selection. No untrusted policy names are opened.
func captureParentNames(paths []string) []string {
	var names []string
	seen := make(map[string]bool)
	for _, path := range paths {
		for i := range path {
			if path[i] == '/' && !seen[path[:i]] {
				seen[path[:i]] = true
				names = append(names, path[:i])
			}
		}
	}
	return names
}

// A moved subtree can retain every selected file, even at the original
// relative paths. Hold each distinct intermediate directory for this
// capture only. The caller releases all descriptors, including on error.
func pinCaptureParents(ctx context.Context, dir int, paths []string, allowMissing bool, held *[]int) ([]capturePin, error) {
	var parents []capturePin
	for _, name := range captureParentNames(paths) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fd, err := openCapturePath(dir, name)
		if allowMissing && err == unix.ENOENT {
			parents = append(parents, capturePin{name: name, fd: -1})
			continue
		}
		if err != nil {
			return nil, ErrCaptureUnavailable
		}
		*held = append(*held, fd)
		p := capturePin{name: name, fd: fd}
		if unix.Fstat(fd, &p.st) != nil || p.st.Mode&unix.S_IFMT != unix.S_IFDIR || p.st.Nlink == 0 || p.st.Ino == 0 {
			return nil, ErrCaptureUnavailable
		}
		parents = append(parents, p)
	}
	return parents, nil
}

func captureFiles(ctx context.Context, root *os.File, paths []string, expected Root, read captureReader) (Root, []File, error) {
	return captureSelection(ctx, root, paths, expected, read, false)
}

// Only reconciliation can report an absent path, encoded as a path-only
// File. Repeated ENOENT is required at every binding check. All other
// resolution errors invalidate the observation, including symlinks.
func captureSelection(ctx context.Context, root *os.File, paths []string, expected Root, read captureReader, allowMissing bool) (Root, []File, error) {
	return captureWithPolicy(ctx, root, paths, expected, read, allowMissing, capturePolicy{})
}

func captureWithPolicy(ctx context.Context, root *os.File, paths []string, expected Root, read captureReader, allowMissing bool, policy capturePolicy) (identity Root, files []File, err error) {
	if ctx == nil || !validatePaths(paths) {
		return Root{}, nil, ErrCaptureScope
	}
	if e := ctx.Err(); e != nil {
		return Root{}, nil, e
	}
	dir, base, err := duplicateRoot(root)
	if err != nil {
		return Root{}, nil, err
	}
	held := []int{dir}
	defer func() {
		for _, fd := range held {
			if unix.Close(fd) != nil && err == nil {
				err = ErrCaptureUnavailable
			}
		}
		if err != nil {
			identity = Root{}
			files = nil
		}
	}()
	// Check the held directory against the independent scope before looking
	// up any selected name. A check on the caller's descriptor alone can race.
	if captureIdentity(base) != expected {
		return Root{}, nil, ErrCaptureScope
	}
	proc, err := unix.Open("/proc/self/fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return Root{}, nil, ErrCaptureUnavailable
	}
	held = append(held, proc)
	var fs unix.Statfs_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return Root{}, nil, ErrCaptureUnavailable
	}
	parents, err := pinCaptureParents(ctx, dir, paths, allowMissing, &held)
	if err != nil {
		return Root{}, nil, err
	}
	pins := make([]capturePin, len(paths))
	seen := make(map[uint64]bool, len(paths))
	remaining := int64(MaxTotalBytes)
	for i, name := range paths {
		if e := ctx.Err(); e != nil {
			return Root{}, nil, e
		}
		fd, openErr := openCapturePath(dir, name)
		if allowMissing && openErr == unix.ENOENT {
			pins[i] = capturePin{name: name, fd: -1}
			continue
		}
		if openErr != nil {
			return Root{}, nil, ErrCaptureUnavailable
		}
		held = append(held, fd)
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Dev != base.Dev || st.Mode&unix.S_IFMT != unix.S_IFREG ||
			st.Ino == 0 || st.Nlink != 1 || st.Size < 0 || seen[st.Ino] {
			return Root{}, nil, ErrCaptureUnavailable
		}
		if st.Size > MaxFileBytes || st.Size > remaining {
			return Root{}, nil, ErrCaptureLimit
		}
		remaining -= st.Size
		seen[st.Ino] = true
		pins[i] = capturePin{name: name, fd: fd, st: st}
	}
	// Inspect the whole pinned selection before the first readable open.
	// The existing per-path and final checks retain these exact modes and owners.
	if !policy.permits(parents, pins) {
		return Root{}, nil, ErrCaptureScope
	}
	if err := policy.verifyDirectories(ctx, parents); err != nil {
		return Root{}, nil, err
	}
	files = make([]File, len(pins))
	for pass := range 2 {
		budget := maxTotalAttrs
		for i, p := range pins {
			if e := ctx.Err(); e != nil {
				return Root{}, nil, e
			}
			if !p.boundPath(dir, base, parents) {
				return Root{}, nil, ErrCaptureChanged
			}
			if p.fd < 0 {
				files[i] = File{Path: p.name}
				continue
			}
			got, readErr := read(ctx, proc, p, &budget)
			if readErr != nil {
				return Root{}, nil, readErr
			}
			if pass != 0 && got != files[i] {
				return Root{}, nil, ErrCaptureChanged
			}
			files[i] = got
		}
	}
	if err := policy.verifyDirectories(ctx, parents); err != nil {
		return Root{}, nil, err
	}
	for _, p := range pins {
		if !p.bound(dir) {
			return Root{}, nil, ErrCaptureChanged
		}
	}
	for i := len(parents) - 1; i >= 0; i-- {
		if !parents[i].bound(dir) {
			return Root{}, nil, ErrCaptureChanged
		}
	}
	if !sameCapture(dir, base) {
		return Root{}, nil, ErrCaptureChanged
	}
	if e := ctx.Err(); e != nil {
		return Root{}, nil, e
	}
	return captureIdentity(base), files, nil
}

// Reopen only the pinned regular file via a kernel process descriptor link.
// Resolving the supplied name for reading again could open a replacement device.
func readCapture(ctx context.Context, proc int, p capturePin, budget *int) (File, error) {
	name := strconv.Itoa(p.fd)
	var link, target unix.Stat_t
	if unix.Fstatat(proc, name, &link, unix.AT_SYMLINK_NOFOLLOW) != nil || link.Mode&unix.S_IFMT != unix.S_IFLNK ||
		unix.Fstatat(proc, name, &target, 0) != nil || !sameCaptureMetadata(target, p.st) {
		return File{}, ErrCaptureChanged
	}
	fd, err := unix.Openat(proc, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return File{}, ErrCaptureUnavailable
	}
	f, err := digestCapture(ctx, fd, p, budget)
	if unix.Close(fd) != nil && err == nil {
		return File{}, ErrCaptureUnavailable
	}
	return f, err
}

func digestCapture(ctx context.Context, fd int, p capturePin, budget *int) (File, error) {
	if !sameCapture(fd, p.st) {
		return File{}, ErrCaptureChanged
	}
	h := sha256.New()
	buf := make([]byte, 32<<10)
	for offset := int64(0); ; {
		if e := ctx.Err(); e != nil {
			return File{}, e
		}
		n, err := unix.Pread(fd, buf[:min(int64(len(buf)), p.st.Size-offset+1)], offset)
		if err != nil {
			return File{}, ErrCaptureUnavailable
		}
		if int64(n) > p.st.Size-offset || n == 0 && offset != p.st.Size {
			return File{}, ErrCaptureChanged
		}
		if n == 0 {
			break
		}
		_, _ = h.Write(buf[:n])
		offset += int64(n)
	}
	attrs, err := captureAttrs(ctx, fd, budget)
	if err != nil {
		return File{}, err
	}
	if !sameCapture(fd, p.st) {
		return File{}, ErrCaptureChanged
	}
	id := captureIdentity(p.st)
	return File{Path: p.name, Device: id.Device, Inode: id.Inode, UID: id.UID, GID: id.GID, Mode: id.Mode,
		Size: strconv.FormatInt(p.st.Size, 10), SHA256: hex.EncodeToString(h.Sum(nil)), XAttrsSHA256: attrs}, nil
}

func attrNames(raw []byte) ([]string, error) {
	var names []string
	for len(raw) > 0 {
		end := bytes.IndexByte(raw, 0)
		if end < 1 || end > 255 {
			return nil, ErrCaptureUnavailable
		}
		if len(names) >= maxAttrs {
			return nil, ErrCaptureLimit
		}
		names = append(names, string(raw[:end]))
		raw = raw[end+1:]
	}
	slices.Sort(names)
	for i := 1; i < len(names); i++ {
		if names[i] == names[i-1] {
			return nil, ErrCaptureUnavailable
		}
	}
	return names, nil
}

func attrSize(n int, err error, limit int) error {
	if err == unix.ERANGE || err == unix.E2BIG || n > limit {
		return ErrCaptureLimit
	}
	if err != nil || n < 0 {
		return ErrCaptureUnavailable
	}
	return nil
}

// Hash length-prefixed raw names and values, including visible ACLs and
// capabilities. A failed or truncated list is never treated as an empty list.
func captureAttrs(ctx context.Context, fd int, budget *int) (string, error) {
	return digestAttrs(ctx, budget,
		func(buf []byte) (int, error) { return unix.Flistxattr(fd, buf) },
		func(name string, buf []byte) (int, error) { return unix.Fgetxattr(fd, name, buf) })
}

func digestAttrs(ctx context.Context, budget *int, enumerate func([]byte) (int, error), get func(string, []byte) (int, error)) (string, error) {
	buf := make([]byte, maxAttrValues)
	list := buf[:min(maxAttrNames, *budget)]
	n, err := enumerate(list)
	if err = attrSize(n, err, len(list)); err != nil {
		return "", err
	}
	names, err := attrNames(list[:n])
	if err != nil {
		return "", err
	}
	*budget -= n
	remaining := min(*budget, maxAttrValues)
	h := sha256.New()
	_, _ = h.Write([]byte(attributeDomain))
	for _, name := range names {
		if e := ctx.Err(); e != nil {
			return "", e
		}
		n, err = get(name, buf[:remaining])
		if err = attrSize(n, err, remaining); err != nil {
			return "", err
		}
		if !writeAttributePart(h, []byte(name)) || !writeAttributePart(h, buf[:n]) {
			return "", ErrCaptureLimit
		}
		*budget -= n
		remaining -= n
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeAttributePart(h hash.Hash, b []byte) bool {
	// A zero-length attribute is valid and keeps the all-zero prefix.
	var length [4]byte
	size := len(b)
	if size > maxAttrValues {
		return false
	}
	if size > 0 {
		binary.BigEndian.PutUint32(length[:], uint32(size))
	}
	_, _ = h.Write(length[:])
	_, _ = h.Write(b)
	return true
}
