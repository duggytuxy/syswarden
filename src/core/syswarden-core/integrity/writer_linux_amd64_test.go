package integrity

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

func TestIntegrityRequiresLiveAuditWriter(t *testing.T) {
	f := newMonitorFixture(t, 12)
	refuse := func(cursor contracts.JournalCursor, want error) {
		t.Helper()
		if s, err := NewSession(f.auth, f.record.Expected, f.log, cursor); s.state != nil ||
			!errors.Is(err, ErrAudit) || !errors.Is(err, want) {
			t.Fatal("baseline opened without exclusive custody", err)
		}
		if m, err := NewMonitor(f.dir, f.record, f.log, cursor); m.state != nil ||
			!errors.Is(err, ErrAudit) || !errors.Is(err, want) {
			t.Fatal("monitor opened without exclusive custody", err)
		}
	}
	refuse(auditFixtureCursor(), journal.ErrConflict)
	other := f.start
	other.JournalID = "another.journal"
	refuse(other, journal.ErrConflict)
	if _, err := f.log.Freeze(f.start); err != nil {
		t.Fatal(err)
	}
	refuse(f.start, journal.ErrSealed)
	if err := f.log.Close(); err != nil {
		t.Fatal(err)
	}
	refuse(f.start, journal.ErrClosed)
	if f.log.AppendAccounting() != (journal.AppendAccounting{Attempts: 2, Acknowledged: 2}) {
		t.Fatal("opening a consumer submitted an event")
	}
}

func TestBoundApprovalLosesAuditWriter(t *testing.T) {
	for _, stage := range []string{"before proposal", "pending", "during approval", "after approval"} {
		t.Run(stage, func(t *testing.T) {
			storage, dir := auditDirectory(t)
			log, err := journal.CreateSegment(dir, auditSegmentName, auditFixtureCursor(), journal.Limits{MaxBytes: 1 << 20, MaxFrames: 12})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = log.Close() }()
			files, parent, loc, record, cursor := approvedLocation(t, log)
			auth, before := record.Authority, record.Expected
			captureWrite(t, files, "approved/monitored.conf", []byte("proposed replacement"))
			s, err := NewBoundSession(parent, loc, auth, before, log, cursor)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			s.session.state.now = func() time.Time { return auth.From.Add(time.Hour) }
			copySession := s
			var doc, sig []byte
			if stage != "before proposal" {
				doc, sig = signedBoundProposal(t, s, auth)
			}
			if stage == "after approval" {
				if head, err := s.Approve(t.Context(), doc, sig, auth); err != nil || head.Generation != before.Generation+1 {
					t.Fatal("replacement failed before audit loss", err)
				}
			}
			snap, err := log.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			acknowledged := log.AppendAccounting().Acknowledged
			collide := func() {
				captureWrite(t, storage, auditSegmentName+".checkpoint.pending", []byte("disputed"))
			}
			if stage != "during approval" {
				collide()
			}
			switch stage {
			case "before proposal":
				doc, err = s.Propose(t.Context(), auth)
				if doc != nil {
					t.Fatal("proposal escaped audit loss")
				}
			case "during approval":
				var head Head
				head, err = s.Approve(&moveOnCheck{Context: t.Context(), move: collide}, doc, sig, auth)
				if head != (Head{}) {
					t.Fatal("approval escaped audit loss")
				}
			default:
				var head Head
				var pos contracts.JournalCursor
				head, pos, err = s.Current()
				if head != (Head{}) || pos != (contracts.JournalCursor{}) {
					t.Fatal("lost custody exposed a current position")
				}
			}
			if !errors.Is(err, ErrAudit) || !errors.Is(err, journal.ErrCheckpointCollision) || s.session.state.pending != nil {
				t.Fatal("lost writer left an active challenge", err)
			}
			if err := storage.Rename(auditSegmentName+".checkpoint.pending", "retained"); err != nil {
				t.Fatal(err)
			}
			if head, err := copySession.Approve(t.Context(), doc, sig, auth); !errors.Is(err, ErrAudit) || head != (Head{}) {
				t.Fatal("restoration revived the challenge", err)
			}
			if data, err := storage.ReadFile(auditSegmentName); err != nil || !bytes.Equal(data, snap.Data) ||
				log.AppendAccounting().Acknowledged != acknowledged {
				t.Fatal("unacknowledged transition changed the audit", err)
			}
			if _, err := VerifyBaseline(record.Document, record.Signature, auth, record.Before, before); err != nil {
				t.Fatal("previous approval changed", err)
			}
		})
	}
}

func TestMonitorAuditLossAcrossIdleAndReconcile(t *testing.T) {
	for _, mode := range []string{"idle drain", "before scan", "during scan", "frozen", "closed"} {
		t.Run(mode, func(t *testing.T) {
			f := newMonitorFixture(t, 16)
			first := f.scan(t, nil)
			f.hints(t, Hints{}, nil)
			f.now = f.now.Add(time.Second)
			captureWrite(t, f.files, "monitored.conf", []byte("new contents"))
			// A second producer legitimately advanced the same handle. The
			// monitor cannot assume that it owns the new position.
			var advanced contracts.JournalCursor
			advance := func() {
				var err error
				advanced, err = appendAudit(f.log, first.Cursor, f.now, "baseline_rejected", sha256.Sum256([]byte("other proposal")))
				if err != nil {
					t.Fatal(err)
				}
			}
			want := journal.ErrConflict
			ctx := t.Context()
			poll := f.m.Poll
			switch mode {
			case "idle drain":
				f.m.state.watch = locationDrain{run: advance}
			case "before scan":
				advance()
				poll = f.m.Reconcile
				ctx = &moveOnCheck{Context: ctx, move: func() { t.Fatal("capture ran on a lost writer") }}
			case "during scan":
				poll = f.m.Reconcile
				ctx = &moveOnCheck{Context: ctx, move: advance}
			case "frozen":
				if _, err := f.log.Freeze(first.Cursor); err != nil {
					t.Fatal(err)
				}
				want = journal.ErrSealed
			case "closed":
				if err := f.log.Close(); err != nil {
					t.Fatal(err)
				}
				want = journal.ErrClosed
			}
			copyMonitor := f.m
			out, err := poll(ctx, first.Head, nil)
			if !errors.Is(err, ErrAudit) || !errors.Is(err, want) || !reflect.DeepEqual(out, Observation{}) {
				t.Fatal("poll released a position or comparison without custody", err)
			}
			if out, err := copyMonitor.Reconcile(t.Context(), first.Head, nil); !errors.Is(err, ErrMonitor) ||
				!reflect.DeepEqual(out, Observation{}) {
				t.Fatal("copied monitor resumed after audit loss", err)
			}
			if want != journal.ErrConflict {
				return
			}
			conflicts := uint64(0)
			if mode == "during scan" {
				conflicts++
			}
			if f.log.AppendAccounting() != (journal.AppendAccounting{Attempts: 5 + conflicts, Acknowledged: 5, Conflicts: conflicts}) {
				t.Fatal("unexpected append or retry")
			}
			if m, err := NewMonitor(f.dir, f.record, f.log, first.Cursor); m.state != nil || !errors.Is(err, journal.ErrConflict) {
				t.Fatal("stale restart accepted", err)
			}
			f.restart(t, advanced)
			recovered := f.scan(t, nil)
			if !recovered.Stale || len(recovered.Changes) != 1 || !recovered.Changes[0].Content || recovered.Head != first.Head {
				t.Fatal("restart hid a coverage gap or learned drift")
			}
			f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale", "fim_match", "baseline_rejected", "fim_stale", "fim_drift")
		})
	}
}
