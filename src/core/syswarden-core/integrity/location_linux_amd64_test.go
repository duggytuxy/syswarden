package integrity

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func syntheticLocation(t *testing.T) (*os.Root, *os.File, Location, Scope) {
	t.Helper()
	r, parent := captureFixture(t)
	if err := r.Mkdir("approved", 0700); err != nil {
		t.Fatal(err)
	}
	captureWrite(t, r, "approved/example.conf", []byte("synthetic-content"))
	child, err := r.Open("approved")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Close() }()
	location := Location{Parent: captureFixtureIdentity(t, parent), Name: "approved", RootID: "root.fixture"}
	scope := Scope{Identity: auditFixtureCursor().Identity, RootID: location.RootID,
		Root: captureFixtureIdentity(t, child), Paths: []string{"example.conf"}}
	return r, parent, location, scope
}

func bindFixture(t *testing.T, parent *os.File, location Location, scope Scope) (*rootBinding, *os.File) {
	t.Helper()
	b, child, err := openLocation(parent, LocationChain{location}, scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := b.close(); err != nil {
			t.Error(err)
		}
		if err := child.Close(); err != nil {
			t.Error(err)
		}
	})
	return b, child
}

func TestLocationDescriptorLifetime(t *testing.T) {
	r, parent, location, scope := syntheticLocation(t)
	if encoded, err := json.Marshal(location); err != nil || string(encoded) != "{}" {
		t.Fatal("private location escaped", err)
	}
	b, child := bindFixture(t, parent, location, scope)
	held := uintptr(b.parent)
	for _, fd := range []uintptr{held, child.Fd()} {
		if flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("descriptor inherited across exec", err)
		}
	}
	if err := parent.Close(); err != nil {
		t.Fatal(err)
	}
	captureWrite(t, r, "sibling", nil)
	captureWrite(t, r, "approved/other", nil)
	if err := b.check(); err != nil {
		t.Fatal("lost independent binding", err)
	}
	if err := b.close(); err != nil {
		t.Fatal(err)
	}
	if b.close() != nil || b.check() != ErrCaptureChanged {
		t.Fatal("closed location was reusable")
	}
	if _, err := unix.FcntlInt(held, unix.F_GETFD, 0); err != unix.EBADF {
		t.Fatal("parent descriptor leaked", err)
	}
	if _, files, err := capture(t.Context(), child, scope.Paths, scope.Root); err != nil || len(files) != 1 {
		t.Fatal("binding consumed the child's descriptor", err)
	}
}

func TestLocationRejectsUnapprovedLookup(t *testing.T) {
	r, parent, location, scope := syntheticLocation(t)
	reject := func(dir *os.File, loc Location, s Scope) {
		t.Helper()
		if b, child, err := openLocation(dir, LocationChain{loc}, s); err != ErrCaptureScope || b != nil || child != nil {
			t.Fatal("invalid binding returned a descriptor or exposed a lookup error", err)
		}
	}
	reject(nil, location, scope)
	other := location
	other.RootID = "another.fixture"
	reject(parent, other, scope)
	other = location
	other.Parent = scope.Root
	reject(parent, other, scope)
	wrong := scope
	wrong.Root = location.Parent
	reject(parent, location, wrong)
	if err := r.Mkdir("group", 0700); err != nil {
		t.Fatal(err)
	}
	if err := r.Rename("approved", "group/approved"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", ".", "..", "/approved", "../approved", "group/approved",
		"group//approved", "-flag", "a\x00b", "end.", strings.Repeat("x", 256)} {
		other = location
		other.Name = name
		reject(parent, other, scope)
	}
}

func TestLocationRejectsChangedEntry(t *testing.T) {
	for _, kind := range []string{"parent-mode", "child-mode", "missing", "replacement", "symlink", "fifo", "regular"} {
		t.Run(kind, func(t *testing.T) {
			r, parent, location, scope := syntheticLocation(t)
			b, child := bindFixture(t, parent, location, scope)
			if kind != "parent-mode" && kind != "child-mode" {
				if err := r.Rename("approved", "moved"); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			switch kind {
			case "parent-mode":
				err = r.Chmod(".", 0500)                     // #nosec G302 -- [0500] This mode changes the bound parent mode without replacing the approved child or losing traversal.
				t.Cleanup(func() { _ = r.Chmod(".", 0700) }) // #nosec G302 -- [0700] This mode restores owner write and traversal on the parent for temporary directory cleanup.
			case "child-mode":
				err = r.Chmod("approved", 0500)                     // #nosec G302 -- [0500] This mode changes only the approved child directory permissions while preserving its identity and traversal.
				t.Cleanup(func() { _ = r.Chmod("approved", 0700) }) // #nosec G302 -- [0700] This mode restores owner write and traversal for removal of the approved child and its contents.
			case "replacement":
				err = r.Mkdir("approved", 0700)
			case "symlink":
				err = r.Symlink("moved", "approved")
			case "fifo":
				err = unix.Mkfifoat(int(parent.Fd()), "approved", 0600)
			case "regular":
				captureWrite(t, r, "approved", nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			if b.check() != ErrCaptureChanged {
				t.Fatal("stale binding accepted")
			}
			if kind != "child-mode" && captureFixtureIdentity(t, child) != scope.Root {
				t.Fatal("lost original directory")
			}
			if kind == "fifo" || kind == "regular" {
				// Matching identity fields alone must never authorize a non-directory.
				var st unix.Stat_t
				if err := unix.Fstatat(int(parent.Fd()), "approved", &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
					t.Fatal(err)
				}
				scope.Root = captureIdentity(st)
			}
			if reopened, dir, err := openLocation(parent, LocationChain{location}, scope); err != ErrCaptureScope || reopened != nil || dir != nil {
				t.Fatal("unapproved entry reopened", err)
			}
		})
	}
}
