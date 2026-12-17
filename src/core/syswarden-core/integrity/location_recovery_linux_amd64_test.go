package integrity

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

func approvedLocation(t *testing.T, log *journal.Segment) (*os.Root, *os.File, Location, BaselineRecord, contracts.JournalCursor) {
	t.Helper()
	files, parent := captureFixture(t)
	const name = "approved"
	if err := files.Mkdir(name, 0700); err != nil {
		t.Fatal(err)
	}
	captureWrite(t, files, name+"/monitored.conf", []byte("synthetic-original"))
	dir, err := files.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()

	start := auditFixtureCursor()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	auth := authorityFor(Scope{Identity: start.Identity, RootID: "root.fixture", Root: captureFixtureIdentity(t, dir), Paths: []string{"monitored.conf"}}, now)
	before, err := InitialHead(auth.Scope)
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewSession(auth, before, log, start)
	if err != nil {
		t.Fatal(err)
	}
	session.state.now = func() time.Time { return now }
	f := approvalFixture{dir: dir, auth: auth, session: session}
	doc, sig := f.proposal(t)
	head, err := session.Approve(t.Context(), dir, doc, sig, auth)
	if err != nil {
		t.Fatal(err)
	}
	current, cursor, err := session.Current()
	if err != nil || current != head {
		t.Fatal("lost approval before monitoring", err)
	}
	location := Location{Parent: captureFixtureIdentity(t, parent), Name: name, RootID: auth.Scope.RootID}
	record := BaselineRecord{Document: doc, Signature: sig, Authority: auth, Before: before, Expected: head}
	return files, parent, location, record, cursor
}

func TestLocationRecoveryInterruptedPublication(t *testing.T) {
	signals := []string{"fim_stale", "fim_invalidated", "fim_incomplete"}
	for accepted, boundary := range []string{"before_stale", "before_invalidated", "before_incomplete", "complete"} {
		t.Run(boundary, func(t *testing.T) {
			// Reserve two frames for approval and two for the initial stale and match.
			limits := journal.Limits{MaxBytes: 1 << 20, MaxFrames: 4 + accepted}
			storage, dir := auditDirectory(t)
			log, err := journal.CreateSegment(dir, auditSegmentName, auditFixtureCursor(), limits)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = log.Close() }()
			files, parent, location, record, cursor := approvedLocation(t, log)
			captureWrite(t, files, "unrelated.conf", []byte("independent"))
			m, err := NewBoundMonitor(parent, location, record, log, cursor)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = m.Close() }()
			now := record.Authority.From.Add(time.Hour)
			m.state.now = func() time.Time { return now }
			first, err := m.Poll(t.Context(), record.Expected, nil)
			if err != nil || !first.Complete || first.ScanOnly || len(first.Changes) != 0 {
				t.Fatal("failed to arm a matching monitor", err)
			}
			prior, err := log.Snapshot()
			if err != nil || prior.Frames != 4 || prior.End != first.Cursor {
				t.Fatal("missing initial acknowledged history", err)
			}

			copyMonitor := m
			if err := files.Rename(location.Name, "moved"); err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Second)
			out, err := m.Poll(t.Context(), record.Expected, nil)
			if !errors.Is(err, ErrStale) {
				t.Fatal("lost location did not invalidate coverage", err)
			}
			counts := log.AppendAccounting()
			if accepted < len(signals) {
				if counts.Full != 1 || counts.Attempts != counts.Acknowledged+1 ||
					!errors.Is(err, ErrAudit) || !errors.Is(err, journal.ErrFull) {
					t.Fatal("missing journal capacity refusal", counts, err)
				}
				if !reflect.DeepEqual(out, Observation{}) {
					t.Fatal("interrupted publication exposed monitor state")
				}
			} else if counts.Attempts != counts.Acknowledged || errors.Is(err, ErrAudit) || !out.Stale || !out.Hints.Invalidated ||
				out.Head != record.Expected || out.Scanned || out.Complete || out.PrivateFiles() != nil ||
				len(out.Changes) != 0 || out.ObservationSHA256 != "" || out.TransactionSHA256 != "" || !out.NextScan.IsZero() {
				t.Fatal("lost location returned a usable comparison", err)
			}

			// Restoring the same inode cannot authorize retries through a monitor copy.
			if err := files.Rename("moved", location.Name); err != nil {
				t.Fatal(err)
			}
			if retry, err := copyMonitor.Poll(t.Context(), record.Expected, nil); !errors.Is(err, ErrMonitor) || !reflect.DeepEqual(retry, Observation{}) {
				t.Fatal("restored name revived a failed monitor", err)
			}
			if log.AppendAccounting() != counts {
				t.Fatal("failed monitor attempted another append")
			}
			if err := errors.Join(m.Close(), log.Close()); err != nil {
				t.Fatal(err)
			}

			// Reopen the unsealed file for inspection only. Derive the exact prefix
			// from the pre-loss cursor without accepting a recovered append position.
			want, expected := prior.Data, prior.End
			for _, code := range signals[:accepted] {
				payload, err := encodeIntegrityEvent(expected, now, code, record.Expected.RecordSHA256, contracts.Field{State: contracts.Unavailable})
				if err != nil {
					t.Fatal(err)
				}
				frame, next, err := contracts.EncodeEventJournalFrame(payload, expected)
				if err != nil {
					t.Fatal(err)
				}
				want = append(want, frame...)
				expected = next
			}
			data, err := storage.ReadFile(auditSegmentName)
			if err != nil || !bytes.Equal(data, want) {
				t.Fatal("persisted history differs from the exact loss prefix", err)
			}
			if accepted == len(signals) && out.Cursor != expected {
				t.Fatal("acknowledged cursor did not cover the complete loss report")
			}
			if _, err := VerifyBaseline(record.Document, record.Signature, record.Authority, record.Before, record.Expected); err != nil {
				t.Fatal("independent approval changed", err)
			}
			if data, err := files.ReadFile("unrelated.conf"); err != nil || string(data) != "independent" {
				t.Fatal("unrelated file changed", err)
			}
		})
	}
}
