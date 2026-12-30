package integrity

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-core/journal"
)

func TestCaptureDescriptorAllowance(t *testing.T) {
	files, anchor, chain, scope := enrollChain(t, "group", "approved")
	p := inspectPolicy(t, files, chain, scope)
	scope.Paths = []string{"example.conf", "nested/a", "nested/b"}
	if err := files.Mkdir("group/approved/nested", 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range scope.Paths[1:] {
		captureWrite(t, files, "group/approved/"+name, []byte("fixture"))
	}
	// Three permanent directories, five distinct watch targets and
	// four further descriptors. Both nested files share one parent.
	n, err := p.CaptureDescriptors(scope)
	if err != nil || n != 12 {
		t.Fatal("shared directory counted incorrectly", n, err)
	}
	deep := scope
	deep.Paths = nil
	for i := range MaxFiles {
		deep.Paths = append(deep.Paths, fmt.Sprintf("d%02d/", i)+strings.Repeat("d/", maxDepth-2)+"leaf")
	}
	if got, err := p.CaptureDescriptors(deep); err != nil || got != 3+maxNotificationWatches+4 {
		t.Fatal("deep selection allowance", got, err)
	}
	deep.Paths = []string{"../outside"}
	if got, err := p.CaptureDescriptors(deep); !errors.Is(err, ErrCaptureScope) || got != 0 {
		t.Fatal("budgeted an invalid selection", err)
	}
	start := auditFixtureCursor()
	log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 8})
	a := authorityFor(scope, time.Now().UTC())
	before, err := InitialHead(scope)
	if err != nil {
		t.Fatal(err)
	}
	account := log.AppendAccounting()
	for _, limit := range []int{-1, n - 1} {
		p.DescriptorLimit = limit
		if s, err := p.NewSession(anchor, a, before, log, start); !errors.Is(err, ErrCaptureLimit) || s.root != nil || log.AppendAccounting() != account {
			t.Fatal("underfunded approval touched the writer", err)
		}
	}
	p.DescriptorLimit = n
	s, err := p.NewSession(anchor, a, before, log, start)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	doc, sig := signedBoundProposal(t, s, a)
	head, err := s.Approve(t.Context(), doc, sig, a)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := s.Current()
	if err != nil || s.Close() != nil {
		t.Fatal("approval cursor unavailable", err)
	}
	record := BaselineRecord{Document: doc, Signature: sig, Authority: a, Before: before, Expected: head}
	p.DescriptorLimit--
	if m, err := p.NewMonitor(anchor, record, log, cursor); !errors.Is(err, ErrCaptureLimit) || m.state != nil {
		t.Fatal("started monitor below the allowance", err)
	}
	p.DescriptorLimit++
	m, err := p.NewMonitor(anchor, record, log, cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if out, err := m.Poll(t.Context(), head, nil); err != nil || !out.Complete || out.ScanOnly || len(out.PrivateFiles()) != 3 {
		t.Fatal("failed to cover shared-parent selection at the allowance", err)
	}
	f := retainedReplacementUntil(t, 3, time.Minute)
	plan := f.restartPlan()
	f.policy.DescriptorLimit = 1
	f.refuseRestart(t, plan, 2, ErrCaptureLimit)
}

func TestProtectedCaptureRefusesWritableSelectionBeforeOpening(t *testing.T) {
	files, anchor, chain, scope := enrollChain(t, "group", "approved")
	const base = "group/approved/"
	if err := files.Mkdir(base+"nested", 0700); err != nil {
		t.Fatal(err)
	}
	captureWrite(t, files, base+"nested/leaf", []byte("private fixture"))
	scope.Paths = []string{"example.conf", "nested/leaf"}
	p := inspectPolicy(t, files, chain, scope)
	start := auditFixtureCursor()
	log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 16})
	a := authorityFor(scope, time.Now().UTC())
	before, err := InitialHead(scope)
	if err != nil {
		t.Fatal(err)
	}
	p.OwnerUID = "0" + scope.Root.UID
	if s, err := p.NewSession(anchor, a, before, log, start); !errors.Is(err, ErrCaptureScope) || s.root != nil {
		t.Fatal("accepted a different owner", err)
	}
	p.OwnerUID = scope.Root.UID
	if err := files.Chmod("group", 0770); err != nil { // #nosec G302 -- [0770] Test refusal of a group-writable ancestor in a private fixture.
		t.Fatal(err)
	}
	writable := p
	writable.Chain = LocationChain{chain[0], chain[1]}
	writable.Chain[1].Parent.Mode = "504"
	if s, err := writable.NewSession(anchor, a, before, log, start); !errors.Is(err, ErrCaptureScope) || s.root != nil {
		t.Fatal("accepted a writable ancestor with matching pins", err)
	}
	if err := files.Chmod("group", 0700); err != nil { // #nosec G302 -- [0700] Restore owner-only traversal of the private fixture.
		t.Fatal(err)
	}
	s, err := p.NewSession(anchor, a, before, log, start)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if _, err := unix.InotifyAddWatch(fd, filepath.Join(anchor.Name(), base, "example.conf"), unix.IN_OPEN); err != nil {
		t.Fatal(err)
	}
	// The second path must be safe before any content is opened.
	if err := files.Chmod(base+"nested", 0770); err != nil { // #nosec G302 -- [0770] Exercise a writable parent below the approved directory.
		t.Fatal(err)
	}
	if doc, err := s.Propose(t.Context(), a); !errors.Is(err, ErrCaptureScope) || doc != nil {
		t.Fatal("accepted an unprotected parent", err)
	}
	buf := make([]byte, 4096)
	if _, err := unix.Read(fd, buf); err != unix.EAGAIN {
		t.Fatal("opened the first file before checking its sibling", err)
	}
	if err := files.Chmod(base+"nested", 0700); err != nil { // #nosec G302 -- [0700] Restore owner-only traversal before the positive control.
		t.Fatal(err)
	}
	doc, sig := signedBoundProposal(t, s, a)
	if n, err := unix.Read(fd, buf); err != nil || n == 0 {
		t.Fatal("positive open control failed", err)
	}
	if err := files.Chmod(base+"nested/leaf", 0602); err != nil { // #nosec G302 -- [0602] Simulate an unsafe selected file inside an owner-only directory.
		t.Fatal(err)
	}
	if got, err := s.Approve(t.Context(), doc, sig, a); !errors.Is(err, ErrCaptureScope) || got != (Head{}) {
		t.Fatal("approved an unprotected file", err)
	}
	if _, err := unix.Read(fd, buf); err != unix.EAGAIN {
		t.Fatal("opened content before refusing the unsafe selection", err)
	}
	if err := files.Chmod(base+"nested/leaf", 0600); err != nil {
		t.Fatal(err)
	}
	doc, sig = signedBoundProposal(t, s, a)
	head, err := s.Approve(t.Context(), doc, sig, a)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := s.Current()
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.StartMonitor(BaselineRecord{Document: doc, Signature: sig, Authority: a, Before: before, Expected: head}, cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := files.Chmod(base+"nested/leaf", 0660); err != nil { // #nosec G302 -- [0660] Confirm that the monitor retained the private file policy after transfer.
		t.Fatal(err)
	}
	if out, err := m.Poll(t.Context(), head, nil); !errors.Is(err, ErrCaptureScope) || out.Complete || out.PrivateFiles() != nil {
		t.Fatal("lost file ownership policy on transfer", err)
	}
	if err := files.Chmod(base+"nested/leaf", 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := m.Reconcile(t.Context(), head, nil); err != nil || !out.Complete || len(out.Changes) != 0 {
		t.Fatal("authorized observation did not recover", err)
	}
}
