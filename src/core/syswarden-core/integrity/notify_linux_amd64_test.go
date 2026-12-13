package integrity

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func notificationFixture(t *testing.T) (*os.Root, *os.File, Scope) {
	t.Helper()
	r, dir := captureFixture(t)
	for _, name := range []string{"etc", "etc/sub"} {
		if err := r.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	paths := []string{"etc/app", "etc/sub/rules"}
	for _, name := range paths {
		captureWrite(t, r, name, []byte("original"))
	}
	return r, dir, Scope{Identity: auditFixtureCursor().Identity, RootID: "root.fixture", Root: captureFixtureIdentity(t, dir), Paths: paths}
}

func watchFixture(t *testing.T) (*os.Root, *notifications) {
	t.Helper()
	r, dir, scope := notificationFixture(t)
	n, err := openNotifications(dir, scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := n.close(); err != nil {
			t.Error(err)
		}
	})
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	return r, n
}

func TestNotificationsObserveOnlySelectedChanges(t *testing.T) {
	r, n := watchFixture(t)
	if len(n.watches) != 5 || n.fd < 0 {
		t.Fatal("root, two parents and two file watches required")
	}
	for cmd, flag := range map[int]int{unix.F_GETFL: unix.O_NONBLOCK, unix.F_GETFD: unix.FD_CLOEXEC} {
		flags, err := unix.FcntlInt(uintptr(n.fd), cmd, 0)
		if err != nil || flags&flag == 0 {
			t.Fatal("unsafe queue descriptor", err)
		}
	}
	check := func(want Hints) {
		t.Helper()
		if got, err := n.drain(); err != nil || got != want {
			t.Fatal("unexpected notification result", got, err)
		}
	}
	check(Hints{})
	captureWrite(t, r, "etc/unrelated", []byte("unrelated"))
	if err := r.Chmod("etc/unrelated", 0400); err != nil {
		t.Fatal(err)
	}
	check(Hints{})
	captureWrite(t, r, "etc/sub/rules", []byte("modified"))
	check(Hints{Dirty: true})
	check(Hints{})
	if err := r.Chmod("etc/app", 0400); err != nil {
		t.Fatal(err)
	}
	check(Hints{Dirty: true})
	if err := n.close(); err != nil {
		t.Fatal(err)
	}
	if got, err := n.drain(); err != errNotifications || !got.Invalidated {
		t.Fatal("closed queue accepted")
	}
}

func TestNotificationsInvalidateDetachedNames(t *testing.T) {
	for _, kind := range []string{"replace", "delete", "rename", "parent", "ancestor"} {
		t.Run(kind, func(t *testing.T) {
			r, n := watchFixture(t)
			var err error
			switch kind {
			case "replace":
				captureWrite(t, r, "etc/next", []byte("replacement"))
				err = r.Rename("etc/next", "etc/app")
			case "delete":
				err = r.Remove("etc/sub/rules")
			case "rename":
				err = r.Rename("etc/app", "etc/moved")
			case "parent":
				err = r.Rename("etc/sub", "etc/moved")
			case "ancestor":
				err = r.Rename("etc", "moved")
			}
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if got, err := n.drain(); err != nil || got != (Hints{Dirty: true, Invalidated: true}) {
					t.Fatal("detached watch was reused", got, err)
				}
			}
		})
	}
}

func TestNotificationsRejectUnverifiedTargets(t *testing.T) {
	for _, kind := range []string{"foreign-root", "scope", "symlink", "parent-link", "hardlink", "special", "missing", "directory"} {
		t.Run(kind, func(t *testing.T) {
			r, dir, s := notificationFixture(t)
			var err error
			switch kind {
			case "foreign-root":
				_, dir = captureFixture(t)
			case "scope":
				s.Paths = []string{"../outside"}
			case "symlink":
				s.Paths = []string{"link"}
				err = r.Symlink("etc/app", "link")
			case "parent-link":
				s.Paths = []string{"link/app"}
				err = r.Symlink("etc", "link")
			case "hardlink":
				err = r.Link("etc/app", "other")
			case "special":
				s.Paths = []string{"fifo"}
				err = unix.Mkfifoat(int(dir.Fd()), "fifo", 0600)
			case "missing":
				err = r.Remove("etc/app")
			case "directory":
				s.Paths = []string{"etc"}
			}
			if err != nil {
				t.Fatal(err)
			}
			if n, err := openNotifications(dir, s); n != nil || err != errNotifications {
				t.Fatal("partial watch escaped", err)
			}
		})
	}
	paths := make([]string, MaxFiles)
	for i := range paths {
		paths[i] = fmt.Sprintf("%02d/", i) + strings.Repeat("x/", maxDepth-2) + "file"
	}
	if !validatePaths(paths) || len(notificationTargets(paths)) != maxNotificationWatches {
		t.Fatal("incorrect watch ceiling")
	}
}

func notificationEvent(wd, mask uint32, name string) []byte {
	const header = unix.SizeofInotifyEvent
	raw := make([]byte, header)
	binary.NativeEndian.PutUint32(raw[:4], wd)
	binary.NativeEndian.PutUint32(raw[4:8], mask)
	if name != "" {
		binary.NativeEndian.PutUint32(raw[12:16], 16)
		raw = append(raw, make([]byte, 16)...)
		copy(raw[header:], name)
	}
	return raw
}

func syntheticNotifications() *notifications {
	return &notifications{fd: -1, watches: map[int]watchedChildren{1: nil, 2: {"selected": true}}}
}

func TestNotificationsDrainLossAndInvalidation(t *testing.T) {
	for _, tc := range []struct {
		label    string
		event    []byte
		overflow bool
	}{
		{"unmounted", notificationEvent(2, unix.IN_UNMOUNT, ""), false},
		{"ignored", notificationEvent(1, unix.IN_IGNORED, ""), false},
		{"renamed", notificationEvent(2, unix.IN_MOVED_TO, "selected"), false},
		{"deleted", notificationEvent(1, unix.IN_DELETE_SELF, ""), false},
		{"overflow", notificationEvent(math.MaxUint32, unix.IN_Q_OVERFLOW, ""), true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			n := syntheticNotifications()
			calls := 0
			read := func(_ int, buf []byte) (int, error) {
				calls++
				switch calls {
				case 1:
					return -1, unix.EINTR
				case 2:
					return copy(buf, append(notificationEvent(1, unix.IN_MODIFY, ""), tc.event...)), nil
				default:
					return -1, unix.EAGAIN
				}
			}
			for range 2 {
				got, err := n.drainWith(read)
				if err != nil || got != (Hints{Dirty: true, Overflow: tc.overflow, Invalidated: true}) || calls != 3 {
					t.Fatal("watch loss was not retained", got, calls, err)
				}
			}
		})
	}
}

func TestNotificationsDrainIsBounded(t *testing.T) {
	for _, interrupted := range []bool{false, true} {
		n := syntheticNotifications()
		calls := 0
		got, err := n.drainWith(func(_ int, buf []byte) (int, error) {
			calls++
			if calls > notificationReads || len(buf) != notificationBuffer {
				t.Fatal("drain exceeded budget")
			}
			if interrupted {
				return -1, unix.EINTR
			}
			return copy(buf, notificationEvent(2, unix.IN_CREATE, "unrelated")), nil
		})
		if err != nil || calls != notificationReads || got != (Hints{Dirty: true, Overflow: true, Invalidated: true}) {
			t.Fatal("incomplete drain was reported as clean", got, calls, err)
		}
	}
}

func TestNotificationsDrainRejectsMalformedInput(t *testing.T) {
	badPadding := notificationEvent(2, unix.IN_DELETE, "selected")
	badPadding[len(badPadding)-1] = 1
	oversize := notificationEvent(2, unix.IN_CREATE, "item")
	binary.NativeEndian.PutUint32(oversize[12:16], math.MaxUint32)
	for _, bad := range [][]byte{
		nil, {0}, notificationEvent(3, unix.IN_MODIFY, ""), notificationEvent(1, 0, ""),
		notificationEvent(2, unix.IN_DELETE, ""), notificationEvent(1, unix.IN_MODIFY, "private"),
		notificationEvent(2, unix.IN_DELETE, "0123456789abcdef"), badPadding, oversize,
		notificationEvent(1, unix.IN_Q_OVERFLOW, ""), notificationEvent(1, unix.IN_OPEN, ""),
	} {
		n := syntheticNotifications()
		calls := 0
		for range 2 {
			got, err := n.drainWith(func(_ int, buf []byte) (int, error) { calls++; return copy(buf, bad), nil })
			if calls != 1 || err != errNotifications || got != (Hints{Dirty: true, Invalidated: true}) {
				t.Fatal("malformed notification was not terminal", got, err)
			}
		}
	}
}
