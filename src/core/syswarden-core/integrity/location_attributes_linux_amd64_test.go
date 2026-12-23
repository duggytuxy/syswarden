package integrity

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-core/journal"
)

func inspectPolicy(t *testing.T, files *os.Root, chain LocationChain, scope Scope) LocationPolicy {
	t.Helper()
	policy := LocationPolicy{Chain: chain}
	name := "."
	for i := 0; i <= len(chain); i++ {
		expected := scope.Root
		if i < len(chain) {
			expected = chain[i].Parent
		}
		dir, err := files.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := InspectDirectoryAttributes(dir, expected)
		if err := errors.Join(err, dir.Close()); err != nil || !validHash(digest) {
			t.Fatal("directory enrollment failed", err)
		}
		policy.XAttrsSHA256 = append(policy.XAttrsSHA256, digest)
		if i < len(chain) {
			name += "/" + chain[i].Name
		}
	}
	return policy
}

func TestLocationAttributePolicyRequiresAllPins(t *testing.T) {
	start := auditFixtureCursor()
	log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 4})
	files, anchor, loc, record, at := approvedLocation(t, log)
	p := inspectPolicy(t, files, LocationChain{loc}, record.Authority.Scope)
	if raw, err := json.Marshal(p); err != nil || string(raw) != "{}" {
		t.Fatal("exposed private policy", err)
	}
	if digest, err := InspectDirectoryAttributes(anchor, record.Authority.Scope.Root); err != ErrCaptureScope || digest != "" {
		t.Fatal("inspected the wrong directory", err)
	}
	budget := maxTotalAttrs
	if digest, err := directoryAttrs(-1, unix.Stat_t{}, &budget); err != ErrCaptureUnavailable || digest != "" {
		t.Fatal("unreadable directory treated as empty", err)
	}
	if digest, err := directoryAttrs(int(anchor.Fd()), unix.Stat_t{}, &budget); err != ErrCaptureChanged || digest != "" {
		t.Fatal("substituted directory returned attributes", err)
	}
	a, b := p.XAttrsSHA256[0], p.XAttrsSHA256[1]
	before := log.AppendAccounting()
	for _, pins := range [][]string{nil, {a}, {a, b, b}, {"", b}, {a, strings.Repeat("X", 64)}, {fingerprint(nil), b}, {a, fingerprint(nil)}} {
		invalid := LocationPolicy{Chain: p.Chain, XAttrsSHA256: pins}
		if s, err := invalid.NewSession(anchor, record.Authority, record.Expected, log, at); err != ErrCaptureScope || s.root != nil {
			t.Fatal("incomplete or changed policy opened a session", err)
		}
		if m, err := invalid.NewMonitor(anchor, record, log, at); err != ErrCaptureScope || m.state != nil {
			t.Fatal("incomplete or changed policy opened a monitor", err)
		}
	}
	if log.AppendAccounting() != before {
		t.Fatal("failed enrollment consumed journal capacity")
	}
}

func TestLocationAttributeReadBudget(t *testing.T) {
	_, dir := captureFixture(t)
	fd := int(dir.Fd())
	if err := unix.Fsetxattr(fd, "user.fixture", []byte("value"), 0); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	budget := maxTotalAttrs
	want, err := directoryAttrs(fd, st, &budget)
	if err != nil || budget >= maxTotalAttrs || !validHash(want) {
		t.Fatal("directory attributes did not consume the shared budget", err)
	}
	budget = maxTotalAttrs - budget
	if digest, err := directoryAttrs(fd, st, &budget); err != nil || digest != want || budget != 0 {
		t.Fatal("exact remaining budget rejected", err)
	}
	if digest, err := directoryAttrs(fd, st, &budget); err != ErrCaptureLimit || digest != "" {
		t.Fatal("exhausted budget authorized a partial directory", err)
	}
}

func TestLocationAttributeApproval(t *testing.T) {
	for index, name := range []string{".", "group", "group/settings", "group/settings/approved"} {
		t.Run(name, func(t *testing.T) {
			files, anchor, chain, scope := enrollChain(t, "group", "settings", "approved")
			dir, err := files.Open(name)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			id := captureFixtureIdentity(t, dir)
			set := func(value string) {
				if err := unix.Fsetxattr(int(dir.Fd()), "user.fixture", []byte(value), 0); err != nil {
					t.Fatal(err)
				}
			}
			set("private-enrollment")
			p := inspectPolicy(t, files, chain, scope)
			start := auditFixtureCursor()
			log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 3})
			now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			auth := authorityFor(scope, now)
			before, err := InitialHead(scope)
			if err != nil {
				t.Fatal(err)
			}
			s, err := p.NewSession(anchor, auth, before, log, start)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			s.session.state.now = func() time.Time { return now }
			original := slices.Clone(p.XAttrsSHA256)
			clear(p.XAttrsSHA256)
			captureWrite(t, files, "group/sibling", []byte("unrelated"))
			doc, sig := signedBoundProposal(t, s, auth)
			ctx := &moveOnCheck{Context: t.Context(), move: func() { set("private-fixture") }}
			if head, err := s.Approve(ctx, doc, sig, auth); !errors.Is(err, ErrCaptureChanged) || head != (Head{}) {
				t.Fatal("directory attribute drift allowed approval", err)
			}
			current, at, err := s.Current()
			if err != nil || current != before || captureFixtureIdentity(t, dir) != id {
				t.Fatal("expected only an attribute change", err)
			}
			after, err := InspectDirectoryAttributes(dir, id)
			if err != nil || after == original[index] {
				t.Fatal("missing visible attribute change", err)
			}
			p.XAttrsSHA256 = original
			if retry, err := p.NewSession(anchor, auth, before, log, at); err != ErrCaptureScope || retry.root != nil {
				t.Fatal("reopening accepted the changed directory", err)
			}
			set("private-enrollment")
			if retry, err := s.Propose(t.Context(), auth); err != ErrCaptureChanged || retry != nil {
				t.Fatal("restoration revived the old session", err)
			}
			(&approvalFixture{log: log, auth: auth}).observations(t, "baseline_proposed", "baseline_changed")
			snap, err := log.Snapshot()
			if err != nil || bytes.Contains(snap.Data, []byte("user.fixture")) || bytes.Contains(snap.Data, []byte("private-fixture")) ||
				bytes.Contains(snap.Data, []byte(after)) || bytes.Contains(doc, []byte(original[index])) {
				t.Fatal("directory policy escaped into approval or audit", err)
			}
		})
	}
}

// Use a minimal Linux default ACL with owner, group and other entries.
// The fixture directory's access mode and existing children stay unchanged.
func setDefaultACL(dir *os.File, group uint16) error {
	raw := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range [][2]uint16{{1, 7}, {4, group}, {32, 0}} {
		raw = binary.LittleEndian.AppendUint16(raw, entry[0])
		raw = binary.LittleEndian.AppendUint16(raw, entry[1])
		raw = binary.LittleEndian.AppendUint32(raw, ^uint32(0))
	}
	return unix.Fsetxattr(int(dir.Fd()), "system.posix_acl_default", raw, 0)
}

func TestLocationAttributeMonitor(t *testing.T) {
	for _, when := range []string{"idle drain", "reconcile", "default ACL"} {
		t.Run(when, func(t *testing.T) {
			files, anchor, chain, scope := enrollChain(t, "group", "approved")
			dir, err := files.Open("group")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			change := func(value byte) error {
				if when == "default ACL" {
					return setDefaultACL(dir, uint16(value))
				}
				return unix.Fsetxattr(int(dir.Fd()), "user.fixture", []byte{value}, 0)
			}
			if err := change(0); err != nil {
				if when == "default ACL" && errors.Is(err, unix.EOPNOTSUPP) {
					t.Skip("temporary filesystem lacks POSIX default ACL support")
				}
				t.Fatal(err)
			}
			p := inspectPolicy(t, files, chain, scope)
			start := auditFixtureCursor()
			log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 9})
			now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			auth := authorityFor(scope, now)
			before, err := InitialHead(scope)
			if err != nil {
				t.Fatal(err)
			}
			s, err := p.NewSession(anchor, auth, before, log, start)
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
			m, err := p.NewMonitor(anchor, record, log, at)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = m.Close() }()
			m.state.now = func() time.Time { return now }
			first, err := m.Poll(t.Context(), head, nil)
			if err != nil || !first.Complete || len(first.Changes) != 0 {
				t.Fatal("initial match failed", err)
			}
			if err := m.state.dropWatch(); err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Second)
			mutate := func() {
				if err := change(5); err != nil {
					t.Fatal(err)
				}
			}
			var out Observation
			if when == "reconcile" {
				m.state.watch = monitorHints{}
				out, err = m.Reconcile(&moveOnCheck{Context: t.Context(), move: mutate}, head, nil)
			} else {
				m.state.watch = locationDrain{run: mutate}
				out, err = m.Poll(t.Context(), head, nil)
			}
			if !errors.Is(err, ErrCaptureChanged) || !errors.Is(err, ErrStale) || !out.Stale || !out.Hints.Invalidated ||
				out.Scanned != (when == "reconcile") || out.Complete || out.Changes != nil || out.PrivateFiles() != nil ||
				!out.NextScan.IsZero() || out.Manager != "unknown" || out.ObservationSHA256 != "" || out.TransactionSHA256 != "" ||
				out.Cursor.NextSequence != first.Cursor.NextSequence+3 || captureFixtureIdentity(t, dir) != chain[1].Parent {
				t.Fatal("same-mode attribute change gave a usable observation", err)
			}
			if retry, err := p.NewMonitor(anchor, record, log, out.Cursor); err != ErrCaptureScope || retry.state != nil {
				t.Fatal("changed directory inherited the approval", err)
			}
			if err := change(0); err != nil {
				t.Fatal(err)
			}
			if _, err := m.Poll(t.Context(), head, nil); err != ErrMonitor {
				t.Fatal("restoration revived the monitor", err)
			}
			fresh, err := p.NewMonitor(anchor, record, log, out.Cursor)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = fresh.Close() }()
			fresh.state.now = func() time.Time { return now.Add(time.Second) }
			recovered, err := fresh.Poll(t.Context(), head, nil)
			if err != nil || !recovered.Complete || !recovered.Stale || len(recovered.Changes) != 0 {
				t.Fatal("restoration failed to preserve the gap", err)
			}
			(&approvalFixture{log: log, auth: auth}).observations(t, "baseline_proposed", "baseline_approved",
				"fim_stale", "fim_match", "fim_stale", "fim_invalidated", "fim_incomplete", "fim_stale", "fim_match")
		})
	}
}
