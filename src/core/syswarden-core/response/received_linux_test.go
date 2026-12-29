package response

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"syswarden-core/capsule"
)

func receivedFixture(t *testing.T, data []byte) *os.File {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := root.WriteFile("received", data, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := root.Open("received")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestReceivedCapsuleUsesOnlyLocalJournalAndRedactedCommitments(t *testing.T) {
	for _, tc := range []struct {
		kind   string
		events []Event
	}{
		{Block, nil},
		{Quarantine, []Event{Applied, Verified}},
		{Isolate, []Event{Applied, RollbackStarted}},
		{Block, []Event{Applied, Verified, Expired, RollbackStarted, RolledBack}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			v, r, log, key := offlineAttempt(t, tc.kind, tc.events...)
			dir := privateDir(t, "")
			name := filepath.Join(dir.Name(), slot(r.plan))
			if err := os.WriteFile(name, log, 0600); err != nil {
				t.Fatal(err)
			}
			e, err := r.Evidence(true)
			if err != nil {
				t.Fatal(err)
			}
			raw := signOffline(t, &v, key, e, r.at)
			incoming := receivedFixture(t, raw)
			if _, err := incoming.Seek(7, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			want, err := v.VerifyRedacted(log, raw, r.at)
			if err != nil || !want.Authentic || want.Complete {
				t.Fatal("bad fixture", err)
			}
			got, err := v.VerifyReceived(dir, incoming, r.at)
			if err != nil || got != want {
				t.Fatal("received file lost observation status", err)
			}
			if pos, err := incoming.Seek(0, io.SeekCurrent); err != nil || pos != 7 {
				t.Fatal("reader moved the cursor", err)
			}
			refuseReceived(t, v, dir, incoming, v.Trust.Snapshot.FreshUntil)
			refuseReceived(t, v, privateDir(t, ""), incoming, r.at)
			if len(tc.events) > 0 {
				full, err := r.Evidence(false)
				if err != nil {
					t.Fatal(err)
				}
				changed := v
				other := signOffline(t, &changed, key, full, r.at)
				refuseReceived(t, changed, dir, receivedFixture(t, other), r.at)
			}
			if err := os.WriteFile(name, log[:len(log)-1], 0600); err != nil {
				t.Fatal(err)
			}
			refuseReceived(t, v, dir, incoming, r.at)
		})
	}
}

func refuseReceived(t *testing.T, v OfflineReview, dir, incoming *os.File, at int64) {
	t.Helper()
	if report, err := v.VerifyReceived(dir, incoming, at); err != ErrProjection || report != (capsule.Report{}) {
		t.Fatal("released assessment for unverified input", err)
	}
}

func TestReceivedCapsuleRejectsAmbiguousHandlesAndAlteredFiles(t *testing.T) {
	v, r, log, key := offlineAttempt(t, Isolate, Applied)
	dir := privateDir(t, "")
	if err := os.WriteFile(filepath.Join(dir.Name(), slot(r.plan)), log, 0600); err != nil {
		t.Fatal(err)
	}
	e, err := r.Evidence(true)
	if err != nil {
		t.Fatal(err)
	}
	raw := signOffline(t, &v, key, e, r.at)
	incoming := receivedFixture(t, raw)
	if report, err := v.VerifyReceived(dir, incoming, r.at); err != nil || !report.Authentic {
		t.Fatal(err)
	}
	refuseReceived(t, v, nil, incoming, r.at)
	refuseReceived(t, v, dir, nil, r.at)
	refuseReceived(t, v, dir, dir, r.at)
	for _, data := range [][]byte{nil, raw[1:], append(bytes.Clone(raw), 0), make([]byte, capsule.MaxBytes+1)} {
		altered := v
		altered.CapsuleSHA256 = fingerprint(data)
		refuseReceived(t, altered, dir, receivedFixture(t, data), r.at)
	}
	changed := v
	changed.HeadSHA256 = fingerprint([]byte("other head"))
	refuseReceived(t, changed, dir, incoming, r.at)
	changed = v
	changed.CapsuleSHA256 = fingerprint([]byte("other capsule"))
	refuseReceived(t, changed, dir, incoming, r.at)
	writable, err := os.OpenFile(incoming.Name(), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	refuseReceived(t, v, dir, writable, r.at)
	if err := writable.Close(); err != nil {
		t.Fatal(err)
	}
	refuseReceived(t, v, dir, writable, r.at)
	if err := incoming.Chmod(0640); err != nil { // #nosec G302 -- [0640] This mode adds group read to a received capsule to verify rejection before restoring 0600 for the hard link case.
		t.Fatal(err)
	}
	refuseReceived(t, v, dir, incoming, r.at)
	if err := incoming.Chmod(0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(incoming.Name(), filepath.Join(t.TempDir(), "alias")); err != nil {
		t.Fatal(err)
	}
	refuseReceived(t, v, dir, incoming, r.at)
}
