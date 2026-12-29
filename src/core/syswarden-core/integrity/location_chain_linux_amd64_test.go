package integrity

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-core/journal"
)

func enrollChain(t *testing.T, names ...string) (*os.Root, *os.File, LocationChain, Scope) {
	t.Helper()
	r, anchor := captureFixture(t)
	id := captureFixtureIdentity(t, anchor)
	var chain LocationChain
	for i, name := range names {
		chain = append(chain, Location{Parent: id, Name: name, RootID: "root.fixture"})
		path := strings.Join(names[:i+1], "/")
		if err := r.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		dir, err := r.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		id = captureFixtureIdentity(t, dir)
		if err := dir.Close(); err != nil {
			t.Fatal(err)
		}
	}
	captureWrite(t, r, strings.Join(names, "/")+"/example.conf", []byte("synthetic-content"))
	return r, anchor, chain, Scope{Identity: auditFixtureCursor().Identity,
		RootID: "root.fixture", Root: id, Paths: []string{"example.conf"}}
}

func TestLocationChainLimits(t *testing.T) {
	for _, test := range []struct {
		name  string
		path  string
		valid bool
	}{
		{"depth", strings.Repeat("dir/", 15) + "leaf", true},
		{"too deep", strings.Repeat("dir/", 16) + "leaf", false},
		{"length", strings.Repeat("a", 255) + "/" + strings.Repeat("b", 254) + "/c", true},
		{"too long", strings.Repeat("a", 255) + "/" + strings.Repeat("b", 255) + "/c", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			files, anchor, chain, scope := enrollChain(t, strings.Split(test.path, "/")...)
			b, root, err := openLocation(anchor, chain, scope)
			if !test.valid {
				if err != ErrCaptureScope || root != nil || b != nil {
					t.Fatal("accepted out-of-budget location", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = b.close(); _ = root.Close() }()
			if len(b.ancestors) != len(chain)-1 || captureFixtureIdentity(t, root) != scope.Root {
				t.Fatal("incomplete chain")
			}
			var held []uintptr
			for _, p := range b.ancestors {
				fd := uintptr(p.fd)
				if flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
					t.Fatal("ancestor may be inherited", err)
				}
				held = append(held, fd)
			}
			if err := anchor.Close(); err != nil {
				t.Fatal(err)
			}
			captureWrite(t, files, chain[0].Name+"/sibling", []byte("independent"))
			clear(chain)
			if err := b.check(); err != nil {
				t.Fatal("lost pins after caller cleanup or a sibling write", err)
			}
			if err := b.close(); err != nil {
				t.Fatal("could not release binding", err)
			}
			if b.close() != nil || b.check() != ErrCaptureChanged {
				t.Fatal("invalid binding lifetime")
			}
			for _, fd := range held {
				if _, err := unix.FcntlInt(fd, unix.F_GETFD, 0); err != unix.EBADF {
					t.Fatal("ancestor descriptor was retained", err)
				}
			}
		})
	}
}

func TestLocationChainRequiresEveryPin(t *testing.T) {
	files, anchor, chain, scope := enrollChain(t, "group", "settings", "approved")
	reject := func(entries LocationChain) {
		t.Helper()
		if b, root, err := openLocation(anchor, entries, scope); err != ErrCaptureScope || b != nil || root != nil {
			t.Fatal("unapproved enrollment returned a usable directory", err)
		}
	}
	reject(nil)
	reject(chain[1:])
	reject(chain[:2])
	for i := range chain {
		for _, name := range []string{"", "..", "group/settings", "../approved", "/approved"} {
			other := slices.Clone(chain)
			other[i].Name = name
			reject(other)
		}
		other := slices.Clone(chain)
		other[i].RootID = "another.fixture"
		reject(other)
		other = slices.Clone(chain)
		other[i].Parent.Mode = "0"
		reject(other)
	}
	if err := files.Symlink("group", "alias"); err != nil {
		t.Fatal(err)
	}
	other := slices.Clone(chain)
	other[0].Name = "alias"
	reject(other)
	if err := files.Symlink("settings", "group/link"); err != nil {
		t.Fatal(err)
	}
	other = slices.Clone(chain)
	other[1].Name = "link"
	reject(other)
}

// Keep the entire lower tree and the leaf's full pathname intact. Neither
// a descriptor-only check nor a comparison of the leaf's inode can see this.
func substituteAncestor(t *testing.T, files *os.Root) {
	t.Helper()
	if err := files.Rename("group", "retained"); err != nil {
		t.Fatal(err)
	}
	if err := files.Mkdir("group", 0700); err != nil {
		t.Fatal(err)
	}
	if err := files.Rename("retained/settings", "group/settings"); err != nil {
		t.Fatal(err)
	}
	captureWrite(t, files, "group/unrelated", []byte("preserve"))
}

func TestLocationChainDuringApproval(t *testing.T) {
	for _, when := range []string{"proposal", "approval"} {
		t.Run(when, func(t *testing.T) {
			files, anchor, chain, scope := enrollChain(t, "group", "settings", "approved")
			start := auditFixtureCursor()
			log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 5})
			now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			auth := authorityFor(scope, now)
			before, err := InitialHead(scope)
			if err != nil {
				t.Fatal(err)
			}
			s, err := NewChainedSession(anchor, chain, auth, before, log, start)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			s.session.state.now = func() time.Time { return now }
			ctx := &moveOnCheck{Context: t.Context(), move: func() { substituteAncestor(t, files) }}
			want := []string{"baseline_changed"}
			if when == "proposal" {
				if doc, err := s.Propose(ctx, auth); !errors.Is(err, ErrCaptureChanged) || doc != nil {
					t.Fatal("released a proposal after losing an ancestor", err)
				}
			} else {
				doc, sig := signedBoundProposal(t, s, auth)
				if head, err := s.Approve(ctx, doc, sig, auth); !errors.Is(err, ErrCaptureChanged) || head != (Head{}) {
					t.Fatal("released an approval after losing an ancestor", err)
				}
				want = append([]string{"baseline_proposed"}, want...)
			}
			(&approvalFixture{log: log, auth: auth}).observations(t, want...)
			head, at, err := s.Current()
			if err != nil || head != before || at.NextSequence != start.NextSequence+uint64(len(want)) {
				t.Fatal("lost last authorized state", err)
			}
			if retry, err := s.Propose(t.Context(), auth); !errors.Is(err, ErrCaptureChanged) || retry != nil {
				t.Fatal("substitute inherited the challenge", err)
			}
			if other, err := NewChainedSession(anchor, chain, auth, before, log, at); err != ErrCaptureScope || other.root != nil {
				t.Fatal("substitute inherited the original enrollment", err)
			}
		})
	}
}

func TestLocationChainMonitorRefusal(t *testing.T) {
	for _, when := range []string{"idle drain", "before idle", "early reconciliation", "changed mode", "full journal"} {
		t.Run(when, func(t *testing.T) {
			files, anchor, chain, scope := enrollChain(t, "group", "settings", "approved")
			start := auditFixtureCursor()
			frames := 7
			if when == "full journal" {
				frames--
			}
			log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: frames})
			now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			auth := authorityFor(scope, now)
			before, err := InitialHead(scope)
			if err != nil {
				t.Fatal(err)
			}
			s, err := NewChainedSession(anchor, chain, auth, before, log, start)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			s.session.state.now = func() time.Time { return now }
			doc, sig := signedBoundProposal(t, s, auth)
			head, err := s.Approve(t.Context(), doc, sig, auth)
			if err != nil || s.Close() != nil {
				t.Fatal("initial approval", err)
			}
			_, at, err := s.Current()
			if err != nil {
				t.Fatal(err)
			}
			record := BaselineRecord{Document: doc, Signature: sig, Authority: auth, Before: before, Expected: head}
			// A descriptor-only monitor would accept the actual approved root.
			root, err := files.Open("group/settings/approved")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			if bad, err := NewChainedMonitor(root, nil, record, log, at); err != ErrCaptureScope || bad.state != nil {
				t.Fatal("empty chain downgraded to descriptor-only operation", err)
			}
			m, err := NewChainedMonitor(anchor, chain, record, log, at)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = m.Close() }()
			m.state.now = func() time.Time { return now }
			first, err := m.Poll(t.Context(), head, nil)
			if err != nil || !first.Complete || first.ScanOnly || len(first.Changes) != 0 {
				t.Fatal("initial match failed", err)
			}
			if err := m.state.dropWatch(); err != nil {
				t.Fatal(err)
			}
			m.state.watch = monitorHints{}
			now = now.Add(time.Second)
			move := func() { substituteAncestor(t, files) }
			var out Observation
			if when == "early reconciliation" {
				out, err = m.Reconcile(&moveOnCheck{Context: t.Context(), move: move}, head, nil)
			} else {
				switch when {
				case "idle drain":
					m.state.watch = locationDrain{run: move}
				case "changed mode":
					if err := files.Chmod("group/settings", 0710); err != nil { // #nosec G302 -- [0710] Change group traversal to invalidate the monitored directory chain.
						t.Fatal(err)
					}
				default:
					move()
				}
				out, err = m.Poll(t.Context(), head, nil)
			}
			if !errors.Is(err, ErrCaptureChanged) || !errors.Is(err, ErrStale) {
				t.Fatal("failed to report a location loss", err)
			}
			want := []string{"baseline_proposed", "baseline_approved", "fim_stale", "fim_match", "fim_stale", "fim_invalidated"}
			if when == "full journal" {
				if !errors.Is(err, ErrAudit) || !errors.Is(err, journal.ErrFull) || !reflect.DeepEqual(out, Observation{}) {
					t.Fatal("uncertain publication exposed a result", err)
				}
			} else {
				want = append(want, "fim_incomplete")
				if errors.Is(err, ErrAudit) || !out.Stale || !out.Hints.Invalidated || out.Complete || !out.NextScan.IsZero() ||
					out.ObservationSHA256 != "" || out.PrivateFiles() != nil || out.Changes != nil || out.Manager != "unknown" ||
					out.Scanned != (when == "early reconciliation") || out.Cursor.NextSequence != first.Cursor.NextSequence+3 {
					t.Fatal("displaced chain yielded usable coverage", err)
				}
			}
			(&approvalFixture{log: log, auth: auth}).observations(t, want...)
			snap, err := log.Snapshot()
			if err != nil || bytes.Contains(snap.Data, []byte("settings")) || bytes.Contains(snap.Data, []byte("example.conf")) {
				t.Fatal("private location in audit", err)
			}
			if when != "changed mode" {
				if data, err := files.ReadFile("group/unrelated"); err != nil || string(data) != "preserve" {
					t.Fatal("replacement was modified", err)
				}
			}
			counts := log.AppendAccounting()
			if _, err := m.Reconcile(t.Context(), head, nil); err != ErrMonitor || log.AppendAccounting() != counts {
				t.Fatal("failed monitor attempted another append")
			}
		})
	}
}
