package integrity

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-core/journal"
)

func enrollDescendant(t *testing.T, files *os.Root, base, name string) DirectoryPin {
	t.Helper()
	dir, err := files.Open(base + name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	id := captureFixtureIdentity(t, dir)
	attrs, err := InspectDirectoryAttributes(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	return DirectoryPin{Path: name, Directory: id, XAttrsSHA256: attrs}
}

func TestEnrolledDescendantsRejectReplacementAndAttributeDrift(t *testing.T) {
	files, anchor, chain, scope := enrollChain(t, "approved")
	const base = "approved/"
	for _, dir := range []string{"shared", "shared/deep"} {
		if err := files.Mkdir(base+dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	scope.Paths = []string{"example.conf", "shared/a", "shared/deep/b", "shared/deep/c"}
	for _, name := range scope.Paths[1:] {
		captureWrite(t, files, base+name, []byte("fixture"))
	}
	p := inspectPolicy(t, files, chain, scope)
	a := enrollDescendant(t, files, base, "shared")
	b := enrollDescendant(t, files, base, "shared/deep")
	if raw, err := json.Marshal(a); err != nil || string(raw) != "{}" {
		t.Fatal("exposed directory enrollment", err)
	}
	invalid := b
	invalid.XAttrsSHA256 = ""
	for _, pins := range [][]DirectoryPin{{}, {a}, {a, a}, {b, a}, {a, b, b}, {a, invalid}} {
		p.Descendants = pins
		if err := p.admit(scope); err != ErrCaptureScope {
			t.Fatal("accepted incomplete or ambiguous enrollment", err)
		}
	}
	p.Descendants = []DirectoryPin{a, b}
	start := auditFixtureCursor()
	log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 24})
	auth := authorityFor(scope, time.Now().UTC())
	before, err := InitialHead(scope)
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.NewSession(anchor, auth, before, log, start)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	clear(p.Descendants)
	doc, sig := signedBoundProposal(t, s, auth)
	// Preserve both selected inodes and their contents under the same
	// paths. Only the enrolled intermediate directory has been replaced.
	rename := func(from, to string) {
		t.Helper()
		if err := files.Rename(base+from, base+to); err != nil {
			t.Fatal(err)
		}
	}
	rename("shared/deep", "retained")
	if err := files.Mkdir(base+"shared/deep", 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"b", "c"} {
		rename("retained/"+name, "shared/deep/"+name)
	}
	if head, err := s.Approve(t.Context(), doc, sig, auth); !errors.Is(err, ErrCaptureChanged) || head != (Head{}) {
		t.Fatal("accepted a replacement directory", err)
	}
	if head, err := s.Approve(t.Context(), doc, sig, auth); !errors.Is(err, ErrPending) || head != (Head{}) {
		t.Fatal("reused a refused proposal", err)
	}
	for _, name := range []string{"b", "c"} {
		rename("shared/deep/"+name, "retained/"+name)
	}
	rename("shared/deep", "other")
	rename("retained", "shared/deep")
	doc, sig = signedBoundProposal(t, s, auth)
	head, err := s.Approve(t.Context(), doc, sig, auth)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := s.Current()
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.StartMonitor(BaselineRecord{Document: doc, Signature: sig, Authority: auth, Before: before, Expected: head}, cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	dir, err := files.Open(base + "shared/deep")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	if err := unix.Fsetxattr(int(dir.Fd()), "user.fixture", []byte("changed"), 0); err != nil {
		t.Fatal(err)
	}
	refuse := func() {
		t.Helper()
		out, err := m.Reconcile(t.Context(), head, nil)
		if !errors.Is(err, ErrCaptureChanged) || out.Complete || out.PrivateFiles() != nil || out.ObservationSHA256 != "" {
			t.Fatal("released rows through a disputed directory", err)
		}
	}
	refuse()
	if err := unix.Fremovexattr(int(dir.Fd()), "user.fixture"); err != nil {
		t.Fatal(err)
	}
	rename("shared/deep", "gone")
	refuse()
	rename("gone", "shared/deep")
	if out, err := m.Reconcile(t.Context(), head, nil); err != nil || !out.Complete || len(out.Changes) != 0 {
		t.Fatal("restored selection disagreed with the approval", err)
	}
	rename("shared/deep/b", "absent")
	out, err := m.Reconcile(t.Context(), head, nil)
	if err != nil || !out.Complete || !slices.Equal(out.Changes, []Change{{Index: 2, Missing: true}}) {
		t.Fatal("lost ordinary leaf absence", err)
	}
}

func TestPrivateReadOnlyCaptureBeforeContent(t *testing.T) {
	files, anchor, chain, scope := enrollChain(t, "approved")
	scope.Paths = []string{"example.conf", "second"}
	captureWrite(t, files, "approved/second", []byte("fixture"))
	p := inspectPolicy(t, files, chain, scope)
	p.PrivateReadOnly = true
	if err := p.admit(scope); err != ErrCaptureScope {
		t.Fatal("admitted a private selection without a trusted owner")
	}
	p.OwnerUID = scope.Root.UID
	start := auditFixtureCursor()
	log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 12})
	auth := authorityFor(scope, time.Now().UTC())
	before, err := InitialHead(scope)
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.NewSession(anchor, auth, before, log, start)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := files.Chmod("approved/example.conf", 0400); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if _, err := unix.InotifyAddWatch(fd, filepath.Join(anchor.Name(), "approved/example.conf"), unix.IN_OPEN); err != nil {
		t.Fatal(err)
	}
	if doc, err := s.Propose(t.Context(), auth); !errors.Is(err, ErrCaptureScope) || doc != nil {
		t.Fatal("accepted an owner-writable second file", err)
	}
	var buf [4096]byte
	if _, err := unix.Read(fd, buf[:]); err != unix.EAGAIN {
		t.Fatal("opened the first file before checking the second")
	}
	if err := files.Chmod("approved/second", 0400); err != nil {
		t.Fatal(err)
	}
	doc, sig := signedBoundProposal(t, s, auth)
	if n, err := unix.Read(fd, buf[:]); err != nil || n <= 0 {
		t.Fatal("read-only positive control failed", err)
	}
	head, err := s.Approve(t.Context(), doc, sig, auth)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := s.Current()
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.StartMonitor(BaselineRecord{Document: doc, Signature: sig, Authority: auth, Before: before, Expected: head}, cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := files.Chmod("approved/second", 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := m.Poll(t.Context(), head, nil); !errors.Is(err, ErrCaptureScope) || out.Complete || out.PrivateFiles() != nil {
		t.Fatal("transferred monitor accepted writable content", err)
	}
	if err := files.Chmod("approved/second", 0400); err != nil {
		t.Fatal(err)
	}
	if out, err := m.Reconcile(t.Context(), head, nil); err != nil || !out.Complete || len(out.Changes) != 0 {
		t.Fatal("restored read-only mode did not recover", err)
	}
}
