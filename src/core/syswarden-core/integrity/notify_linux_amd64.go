package integrity

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"math"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Hints can trigger a scan, never establish a verdict or an event count.
// Overflow includes exhaustion of the local drain budget. Invalidated means
// that another observation interval requires a fresh set of watches.
type Hints struct {
	Dirty, Overflow, Invalidated bool
}

const (
	maxNotificationWatches = 1 + MaxFiles*maxDepth
	notificationReads      = 8
	notificationBuffer     = 4096
	watchDetached          = unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_UNMOUNT | unix.IN_IGNORED
	entryChanged           = unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO
	contentChanged         = unix.IN_MODIFY | unix.IN_CLOSE_WRITE
)

var errNotifications = errors.New("integrity notifications unavailable")

// A nil child set denotes a file. Parent watches only report selected names.
// No event payload, cookie or raw name is retained.
type watchedChildren map[string]bool

type notifications struct {
	mu      sync.Mutex
	fd      int
	watches map[int]watchedChildren
	stopped Hints
	failed  bool
}

func openNotifications(root *os.File, scope Scope) (*notifications, error) {
	if _, err := scopeDigest(scope); err != nil {
		return nil, errNotifications
	}
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		return nil, errNotifications
	}
	n := &notifications{fd: fd, watches: make(map[int]watchedChildren)}
	if err = n.install(root, scope); err != nil {
		_ = n.close()
		return nil, errNotifications
	}
	return n, nil
}

func notificationTargets(paths []string) map[string]watchedChildren {
	targets := make(map[string]watchedChildren)
	for _, file := range paths {
		targets[file] = nil
		for child := file; child != "."; child = path.Dir(child) {
			parent := path.Dir(child)
			if targets[parent] == nil {
				targets[parent] = make(watchedChildren)
			}
			targets[parent][strings.Clone(path.Base(child))] = true
		}
	}
	return targets
}

// Pin every component while installing the complete set, then release the
// temporary references so they do not postpone deletion notifications. The
// kernel watches the inodes. The surrounding scan must establish current state.
func (n *notifications) install(root *os.File, scope Scope) (err error) {
	dir, base, err := duplicateRoot(root)
	if err != nil {
		return errNotifications
	}
	held := []int{dir}
	defer func() {
		for _, fd := range held {
			if unix.Close(fd) != nil {
				err = errNotifications
			}
		}
	}()
	if captureIdentity(base) != scope.Root {
		return errNotifications
	}
	proc, err := unix.Open("/proc/self/fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return errNotifications
	}
	held = append(held, proc)
	var fs unix.Statfs_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return errNotifications
	}

	targets := notificationTargets(scope.Paths)
	if len(targets) > maxNotificationWatches {
		return errNotifications
	}
	pins := make([]capturePin, 0, len(targets))
	for _, name := range slices.Sorted(maps.Keys(targets)) {
		fd, openErr := openCapturePath(dir, name)
		if openErr != nil {
			return errNotifications
		}
		held = append(held, fd)
		p := capturePin{name: name, fd: fd}
		if unix.Fstat(fd, &p.st) != nil || p.st.Dev != base.Dev || p.st.Ino == 0 || p.st.Nlink == 0 ||
			!n.attach(proc, p, targets[name]) {
			return errNotifications
		}
		pins = append(pins, p)
	}
	for _, p := range pins {
		if !p.bound(dir) {
			return errNotifications
		}
	}
	if !sameCapture(dir, base) {
		return errNotifications
	}
	return nil
}

// inotify_add_watch accepts a path rather than an fd. Resolve only the
// kernel link for the held descriptor and compare its target on both sides.
func (n *notifications) attach(proc int, p capturePin, children watchedChildren) bool {
	mask := uint32(unix.IN_ATTRIB | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MASK_CREATE)
	if children != nil {
		if p.st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return false
		}
		mask |= unix.IN_ONLYDIR | entryChanged
	} else {
		if p.st.Mode&unix.S_IFMT != unix.S_IFREG || p.st.Nlink != 1 {
			return false
		}
		mask |= contentChanged
	}
	number := strconv.Itoa(p.fd)
	link := "/proc/self/fd/" + number
	matches := func() bool {
		var entry, target unix.Stat_t
		return unix.Fstatat(proc, number, &entry, unix.AT_SYMLINK_NOFOLLOW) == nil && entry.Mode&unix.S_IFMT == unix.S_IFLNK &&
			unix.Stat(link, &target) == nil && sameCaptureMetadata(target, p.st) && sameCapture(p.fd, p.st)
	}
	if !matches() {
		return false
	}
	wd, err := unix.InotifyAddWatch(n.fd, link, mask)
	if err != nil || wd <= 0 || !matches() {
		return false
	}
	if _, duplicate := n.watches[wd]; duplicate {
		return false
	}
	n.watches[wd] = children
	return true
}

func (n *notifications) close() error {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.watches == nil {
		return nil
	}
	n.watches = nil
	if unix.Close(n.fd) != nil {
		return errNotifications
	}
	return nil
}

func (n *notifications) drain() (Hints, error) {
	return n.drainWith(unix.Read)
}

func (n *notifications) drainWith(read func(int, []byte) (int, error)) (Hints, error) {
	if n == nil {
		return Hints{Dirty: true, Invalidated: true}, errNotifications
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.watches == nil || n.failed {
		return Hints{Dirty: true, Invalidated: true, Overflow: n.stopped.Overflow}, errNotifications
	}
	if n.stopped.Invalidated {
		return n.stopped, nil
	}

	var hints Hints
	buf := make([]byte, notificationBuffer)
	defer clear(buf)
	for range notificationReads {
		count, err := read(n.fd, buf)
		if count <= 0 && err == unix.EINTR {
			continue
		}
		if count <= 0 && err == unix.EAGAIN {
			if hints.Invalidated {
				n.stopped = hints
			}
			return hints, nil
		}
		if err != nil || count <= 0 || count > len(buf) || !n.parse(buf[:count], &hints) {
			hints.Dirty, hints.Invalidated = true, true
			n.failed, n.stopped = true, hints
			return hints, errNotifications
		}
	}
	// The queue was not proven empty, even if the last read was short.
	n.stopped = Hints{Dirty: true, Overflow: true, Invalidated: true}
	return n.stopped, nil
}

func (n *notifications) parse(batch []byte, h *Hints) bool {
	const header = unix.SizeofInotifyEvent
	for len(batch) > 0 {
		if len(batch) < header {
			return false
		}
		wd := binary.NativeEndian.Uint32(batch[:4])
		mask := binary.NativeEndian.Uint32(batch[4:8])
		size := int(binary.NativeEndian.Uint32(batch[12:16]))
		batch = batch[header:]
		if size > 256 || size%header != 0 || size > len(batch) {
			return false
		}
		raw := batch[:size]
		batch = batch[size:]
		if mask == unix.IN_Q_OVERFLOW && wd == math.MaxUint32 && size == 0 {
			*h = Hints{Dirty: true, Overflow: true, Invalidated: true}
			continue
		}
		children, ok := n.watches[int(wd)]
		change := mask &^ uint32(unix.IN_ISDIR)
		if !ok || change == 0 || change&^uint32(watchDetached|entryChanged|contentChanged|unix.IN_ATTRIB) != 0 {
			return false
		}
		if len(raw) > 0 {
			end := bytes.IndexByte(raw, 0)
			if children == nil || end <= 0 || bytes.IndexByte(raw[:end], '/') >= 0 ||
				len(bytes.Trim(raw[end:], "\x00")) != 0 || change&^uint32(entryChanged|unix.IN_ATTRIB) != 0 {
				return false
			}
			if !children[string(raw[:end])] {
				continue
			}
		} else if change&entryChanged != 0 {
			return false
		}
		h.Dirty = true
		if change&(entryChanged|watchDetached) != 0 {
			h.Invalidated = true
		}
	}
	return true
}
