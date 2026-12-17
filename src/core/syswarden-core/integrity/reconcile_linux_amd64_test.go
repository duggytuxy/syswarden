package integrity

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"syswarden-core/journal"
)

func TestBoundMonitorEarlyReconciliation(t *testing.T) {
	for _, caseName := range []string{"missed change", "late start", "wrong head", "lost directory", "cancelled", "journal full"} {
		t.Run(caseName, func(t *testing.T) {
			frames := 16
			if caseName == "journal full" {
				frames = 4
			}
			log := auditFixtureSegment(t, auditFixtureCursor(), journal.Limits{MaxBytes: 1 << 20, MaxFrames: frames})
			files, parent, loc, record, cursor := approvedLocation(t, log)
			m, err := NewBoundMonitor(parent, loc, record, log, cursor)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = m.Close() }()
			now := record.Authority.From.Add(time.Hour)
			m.state.now = func() time.Time { return now }
			current := record.Expected
			first, err := m.Poll(t.Context(), current, nil)
			if err != nil || !first.Complete || len(first.Changes) != 0 || first.ScanOnly {
				t.Fatal("starting observation", err)
			}
			if err := m.state.dropWatch(); err != nil {
				t.Fatal(err)
			}
			captureWrite(t, files, "approved/monitored.conf", []byte("unreported modification"))
			now = first.NextScan.Add(-5 * time.Second)
			idle, err := m.Poll(t.Context(), current, nil)
			if err != nil || idle.Scanned || idle.Complete || idle.Cursor != first.Cursor || idle.NextScan != first.NextScan {
				t.Fatal("ordinary idle poll changed", err)
			}
			ctx := t.Context()
			switch caseName {
			case "wrong head":
				current.Generation++
			case "lost directory":
				if err := files.Rename(loc.Name, "moved"); err != nil {
					t.Fatal(err)
				}
			case "late start":
				now = first.NextScan.Add(time.Nanosecond)
			case "cancelled":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			}
			out, err := m.Reconcile(ctx, current, nil)
			switch caseName {
			case "missed change", "late start":
				if err != nil || !out.Scanned || !out.Complete || out.Head != record.Expected || out.Started != now || out.NextScan != now.Add(ScanInterval) ||
					out.Stale != (caseName == "late start") || !slices.Equal(out.Changes, []Change{{Content: true}}) || out.ScanOnly || out.Hints.Dirty {
					t.Fatal("incorrect early comparison or missed gap", err)
				}
				next, err := m.Poll(t.Context(), current, nil)
				if err != nil || next.Scanned || next.Cursor != out.Cursor || next.NextScan != out.NextScan {
					t.Fatal("repeated comparison", err)
				}
				return
			case "cancelled":
				if !errors.Is(err, context.Canceled) || out.Complete || !out.NextScan.IsZero() {
					t.Fatal("cancelled scan renewed coverage", err)
				}
				next, err := m.Poll(t.Context(), current, nil)
				if err != nil || !next.Complete || !slices.Equal(next.Changes, []Change{{Content: true}}) {
					t.Fatal("retry suppressed", err)
				}
				return
			case "journal full":
				if !errors.Is(err, ErrAudit) || !errors.Is(err, journal.ErrFull) || out.Cursor.NextSequence != 0 {
					t.Fatal("uncertain write acknowledged", err)
				}
			default:
				if !errors.Is(err, ErrStale) || !out.Stale {
					t.Fatal("lost authority ignored", err)
				}
			}
			if out.Complete || out.PrivateFiles() != nil || out.ObservationSHA256 != "" || !out.NextScan.IsZero() {
				t.Fatal("released unauthorized coverage")
			}
			if _, err := m.Reconcile(t.Context(), record.Expected, nil); !errors.Is(err, ErrMonitor) {
				t.Fatal("early scan revived a stopped monitor")
			}
		})
	}
}
