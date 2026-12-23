package response

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"syswarden-core/capsule"
)

func receivedRollback(t *testing.T) recoveredAppendCase {
	t.Helper()
	c := recoveredAppendFixture(t, Isolate, Failed, Applied, RollbackStarted)
	if _, err := Record(c.view.Directory, c.view.Selection.History, c.access.Proposed); err != nil {
		t.Fatal(err)
	}
	c.view.Selection.History = Receipt{}
	return c
}

func TestReceivedAppendRequiresLocalJournal(t *testing.T) {
	c := receivedRollback(t)
	v, prefix, next := c.received(t)
	current := func() (RecoveredAppendAccess, error) { return c.access, nil }
	want, err := v.ReviewReceivedAppend(prefix, next, current)
	if err != nil || len(want) == 0 {
		t.Fatal("valid signed window refused", err)
	}
	check := func(bad IncidentReview) {
		t.Helper()
		if frame, err := bad.ReviewReceivedAppend(prefix, next, current); err != ErrProjection || frame != nil {
			t.Fatal("released a frame without journal continuity", err)
		}
	}
	bad := v
	bad.Basis.Trust.Source.Anchor.NextSequence++
	check(bad)
	bad = v
	bad.Basis.Trust.ExpectedNext.Cursor.NextSequence++
	check(bad)
	// Restrict fault injection to the two publications in this fixture.
	const segment = "segment-0123456789abcdef0123456789abcdef.swj"
	if v.Basis.Name != segment {
		t.Fatal("unexpected journal fixture")
	}
	root, err := os.OpenRoot(v.Basis.Directory.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	held, err := v.Basis.Directory.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := root.Stat("."); err != nil || !os.SameFile(held, opened) {
		t.Fatal("journal directory changed", err)
	}
	for _, name := range []string{segment, segment + ".checkpoint"} {
		data, err := root.ReadFile(name)
		if err != nil || len(data) == 0 {
			t.Fatal("missing publication", err)
		}
		torn := data[:len(data)-1]
		if err := root.WriteFile(name, torn, 0600); err != nil {
			t.Fatal(err)
		}
		check(v)
		if after, err := root.ReadFile(name); err != nil || !bytes.Equal(after, torn) {
			t.Fatal("review modified the damaged publication", err)
		}
		if err := root.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := v.ReviewReceivedAppend(prefix, next, current); err != nil || !bytes.Equal(got, want) {
			t.Fatal("original publication no longer matches", err)
		}
	}
}

func TestReceivedAppendPreservesIncidentGaps(t *testing.T) {
	c := receivedRollback(t)
	v, prefix, next := c.received(t)
	current := func() (RecoveredAppendAccess, error) { return c.access, nil }
	frame, err := v.ReviewReceivedAppend(prefix, next, current)
	if err != nil || !bytes.Contains(frame, []byte("Sources missing 1 / Contradictions 0 / Degraded true")) ||
		!bytes.Contains(frame, []byte("History failed / Observation redacted / Rollback missing")) {
		t.Fatal("lost the original gaps or the failed rollback", err)
	}
	// A different replay plan still authenticates the same decision. It
	// omits the missing source, so its digest cannot explain this attempt.
	v.Basis.RequiredNativeSources = v.Basis.RequiredNativeSources[:1]
	other, digest, err := v.Basis.Replay()
	if err != nil || other.MissingSources != 0 || other.Verdict.Value != "block" || digest == c.access.IncidentSHA256 {
		t.Fatal("expected an independently valid alternative basis", err)
	}
	if data, err := v.ReviewReceivedAppend(prefix, next, current); err != ErrProjection || data != nil {
		t.Fatal("a different replay plan hid a source gap", err)
	}
}

func TestReceivedAppendRequiresPrivateFiles(t *testing.T) {
	c := receivedRollback(t)
	v, prefix, next := c.received(t)
	never := func() (RecoveredAppendAccess, error) {
		t.Fatal("invalid files reached the authority resolver")
		return c.access, nil
	}
	refuse := func(view IncidentReview, a, b *os.File) {
		t.Helper()
		if frame, err := view.ReviewReceivedAppend(a, b, never); err != ErrProjection || frame != nil {
			t.Fatal("accepted ambiguous capsule files", err)
		}
	}
	refuse(c.view, prefix, next) // Two sources for the prefix.
	alias, err := os.Open(prefix.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = alias.Close() }()
	refuse(v, prefix, alias)
	writable, err := os.OpenFile(next.Name(), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writable.Close() }()
	for _, invalid := range []*os.File{nil, v.Directory, writable, receivedFixture(t, nil), receivedFixture(t, make([]byte, capsule.MaxBytes+1))} {
		refuse(v, invalid, next)
		refuse(v, prefix, invalid)
	}
	if data, err := v.ReviewReceivedAppend(prefix, next, nil); err != ErrProjection || data != nil {
		t.Fatal("display without a recovery grant", err)
	}
	current := func() (RecoveredAppendAccess, error) { return c.access, nil }
	if data, err := v.ReviewReceivedAppend(next, prefix, current); err != ErrProjection || data != nil {
		t.Fatal("accepted reversed capsule order", err)
	}
}

func TestReceivedAppendStopsAtCustodyChange(t *testing.T) {
	c := receivedRollback(t)
	for _, side := range []string{"prefix", "successor"} {
		for i, change := range []string{"content", "extra link", "closed", "metadata only"} {
			t.Run(side+"/"+change, func(t *testing.T) {
				v, prefix, next := c.received(t)
				file := prefix
				if side == "successor" {
					file = next
				}
				// The four boundaries are the grant and peer checks before
				// local replay, followed by both checks again after replay.
				calls := 0
				check := func() {
					calls++
					if calls != i+1 {
						return
					}
					var err error
					switch change {
					case "content":
						err = os.WriteFile(file.Name(), []byte("other"), 0600)
					case "extra link":
						err = os.Link(file.Name(), filepath.Join(t.TempDir(), "alias"))
					case "closed":
						err = file.Close()
					case "metadata only":
						at := time.Unix(testStart, 0)
						err = os.Chtimes(file.Name(), at, at)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				active := false
				v.Reader, v.Selection.Peer = reviewReader(t, c.next.plan.Identity, func() time.Time {
					if active {
						check()
					}
					return time.Unix(c.next.at+10, 0)
				})
				active = true
				raw, err := v.ReviewReceivedAppend(prefix, next, func() (RecoveredAppendAccess, error) {
					check()
					return c.access, nil
				})
				if err != ErrProjection || raw != nil || calls != i+1 {
					t.Fatal("changed custody reached a later check or display", calls, err)
				}
			})
		}
	}
}

// Swap one private fixture entry for a copy. Keep both objects for comparison
// after the operation under test returns.
func replaceWithCopy(t *testing.T, dir *os.File, entry string) {
	t.Helper()
	root, err := os.OpenRoot(dir.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	held, err := dir.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := root.Stat("."); err != nil || !os.SameFile(held, opened) {
		t.Fatal("fixture directory changed", err)
	}
	data, err := root.ReadFile(entry)
	if err != nil || len(data) == 0 {
		t.Fatal("missing fixture", err)
	}
	if err := root.Rename(entry, "original"); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(entry, data, 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, name := range []string{"original", entry} {
			if got, err := root.ReadFile(name); err != nil || !bytes.Equal(got, data) {
				t.Error("operation modified evidence", err)
			}
		}
	})
}

// Identical bytes under a replacement name still invalidate a read lease.
// Exercise both authority calls and both peer checks around local replay.
func TestReceivedAppendStopsAtJournalReplacement(t *testing.T) {
	for _, file := range []string{"segment", "checkpoint", "transaction"} {
		for boundary, stage := range []string{"initial grant", "initial peer", "final grant", "final peer"} {
			t.Run(file+"/"+stage, func(t *testing.T) {
				c := receivedRollback(t)
				v, prefix, next := c.received(t)
				if v.Basis.Name != "segment-0123456789abcdef0123456789abcdef.swj" {
					t.Fatal("unexpected publication")
				}
				dir, entry := v.Basis.Directory, v.Basis.Name
				switch file {
				case "checkpoint":
					entry += ".checkpoint"
				case "transaction":
					dir, entry = v.Directory, slot(c.next.plan)
				}
				calls := 0
				check := func() {
					calls++
					if calls == boundary+1 {
						replaceWithCopy(t, dir, entry)
					}
				}
				active := false
				v.Reader, v.Selection.Peer = reviewReader(t, c.next.plan.Identity, func() time.Time {
					if active {
						check()
					}
					return time.Unix(c.next.at+10, 0)
				})
				active = true
				frame, err := v.ReviewReceivedAppend(prefix, next, func() (RecoveredAppendAccess, error) {
					check()
					return c.access, nil
				})
				if err != ErrProjection || frame != nil || calls != boundary+1 {
					t.Fatal("journal replacement reached another callback or display", calls, err)
				}
			})
		}
	}
}
