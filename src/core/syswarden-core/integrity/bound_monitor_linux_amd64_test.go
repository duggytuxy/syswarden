package integrity

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"syswarden-core/journal"
)

type locationDrain struct{ run func() }

func (d locationDrain) drain() (Hints, error) { d.run(); return Hints{}, nil }
func (locationDrain) close() error            { return nil }

func TestBoundMonitorRechecksEveryPoll(t *testing.T) {
	for _, when := range []string{"before first poll", "during scan", "idle without notifications", "during idle drain", "scheduled scan", "overflow", "queued overflow", "no watcher"} {
		t.Run(when, func(t *testing.T) {
			log := auditFixtureSegment(t, auditFixtureCursor(), journal.Limits{MaxBytes: 1 << 20, MaxFrames: 24})
			files, parent, loc, record, cursor := approvedLocation(t, log)
			before := record.Expected
			m, err := NewBoundMonitor(parent, loc, record, log, cursor)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = m.Close() }()
			now := record.Authority.From.Add(time.Hour)
			m.state.now = func() time.Time { return now }
			ctx := t.Context()
			move := func() {
				if err := files.Rename(loc.Name, "moved"); err != nil {
					t.Fatal(err)
				}
				if err := files.Mkdir(loc.Name, 0700); err != nil {
					t.Fatal(err)
				}
				captureWrite(t, files, "approved/monitored.conf", []byte("synthetic-original"))
			}
			codes := []string{"baseline_proposed", "baseline_approved"}
			if when != "before first poll" && when != "during scan" {
				first, err := m.Poll(ctx, before, nil)
				if err != nil || !first.Complete || len(first.Changes) != 0 || first.ScanOnly {
					t.Fatal("initial watch failed", err)
				}
				codes = append(codes, "fim_stale", "fim_match")
				if err := m.state.dropWatch(); err != nil {
					t.Fatal(err)
				}
				if when != "no watcher" {
					m.state.watch = monitorHints{}
				}
				now = now.Add(time.Second)
				if when == "scheduled scan" {
					now = first.NextScan
				}
				if when == "overflow" || when == "queued overflow" {
					m.state.watch = monitorHints{h: Hints{Dirty: true, Overflow: true, Invalidated: true}}
				}
			}
			scanning := false
			switch when {
			case "during idle drain":
				m.state.watch = locationDrain{run: move}
			case "during scan", "scheduled scan", "overflow":
				scanning = true
				ctx = &moveOnCheck{Context: ctx, move: move}
			default:
				move()
			}
			out, err := m.Poll(ctx, before, nil)
			if !errors.Is(err, ErrStale) || !errors.Is(err, ErrCaptureChanged) || errors.Is(err, ErrAudit) ||
				out.Scanned != scanning || out.Complete || !out.Stale || !out.Hints.Invalidated || !out.NextScan.IsZero() ||
				out.Head != before || out.Changes != nil || out.PrivateFiles() != nil || out.ObservationSHA256 != "" ||
				out.Manager != "unknown" || out.TransactionSHA256 != "" {
				t.Fatal("released coverage for a displaced root", err)
			}
			codes = append(codes, "fim_stale")
			if when == "overflow" || when == "queued overflow" {
				codes = append(codes, "fim_overflow")
			}
			codes = append(codes, "fim_invalidated")
			scanOnly := when == "before first poll" || when == "no watcher"
			if out.ScanOnly != scanOnly || out.Hints.Overflow != (when == "overflow" || when == "queued overflow") {
				t.Fatal("loss signal dropped")
			}
			if scanOnly {
				codes = append(codes, "fim_scan_only")
			}
			codes = append(codes, "fim_incomplete")
			f := approvalFixture{log: log, auth: record.Authority}
			f.observations(t, codes...)
			if out.Cursor.NextSequence != auditFixtureCursor().NextSequence+uint64(len(codes)) {
				t.Fatal("missing gap records")
			}
			if other, err := NewBoundMonitor(parent, loc, record, log, out.Cursor); !errors.Is(err, ErrCaptureScope) || other.state != nil {
				t.Fatal("new directory inherited approval", err)
			}
			if files.Rename("approved", "substitute") != nil || files.Rename("moved", "approved") != nil {
				t.Fatal("restore original directory")
			}
			if _, err := m.Poll(t.Context(), before, nil); !errors.Is(err, ErrMonitor) {
				t.Fatal("restored path revived a failed monitor")
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			captureWrite(t, files, "approved/monitored.conf", []byte("separate change"))
			next, err := NewBoundMonitor(parent, loc, record, log, out.Cursor)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = next.Close() }()
			match, err := next.Poll(t.Context(), before, nil)
			if err != nil || !match.Complete || !match.Stale || !slices.Equal(match.Changes, []Change{{Content: true}}) ||
				len(match.PrivateFiles()) != 1 || match.Head != before {
				t.Fatal("independent restart lost the original baseline", err)
			}
			if data, err := files.ReadFile("substitute/monitored.conf"); err != nil || string(data) != "synthetic-original" {
				t.Fatal("replacement modified", err)
			}
		})
	}
}

func TestBoundMonitorDeadlineWithoutHints(t *testing.T) {
	log := auditFixtureSegment(t, auditFixtureCursor(), journal.Limits{MaxBytes: 1 << 20, MaxFrames: 12})
	files, parent, loc, record, cursor := approvedLocation(t, log)
	bad := record
	bad.Signature = nil
	if m, err := NewBoundMonitor(parent, loc, bad, log, cursor); err == nil || m.state != nil {
		t.Fatal("unauthenticated baseline accepted")
	}
	m, err := NewBoundMonitor(parent, loc, record, log, cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := parent.Close(); err != nil {
		t.Fatal(err)
	}
	now := record.Authority.From.Add(time.Hour)
	m.state.now = func() time.Time { return now }
	first, err := m.Poll(t.Context(), record.Expected, nil)
	if err != nil || !first.Complete || first.ScanOnly || len(first.Changes) != 0 {
		t.Fatal(err)
	}
	if err := m.state.dropWatch(); err != nil {
		t.Fatal(err)
	}
	captureWrite(t, files, "approved/monitored.conf", []byte("missed write"))
	captureWrite(t, files, "sibling", []byte("unrelated"))
	now = first.NextScan.Add(-time.Nanosecond)
	idle, err := m.Poll(t.Context(), record.Expected, nil)
	if err != nil || idle.Scanned || idle.Complete || !idle.ScanOnly || idle.Cursor != first.Cursor || idle.NextScan != first.NextScan {
		t.Fatal("idle poll advanced coverage", err)
	}
	now = first.NextScan
	next, err := m.Poll(t.Context(), record.Expected, nil)
	if err != nil || !next.Complete || next.Stale || next.Head != first.Head || next.ScanOnly || !slices.Equal(next.Changes, []Change{{Content: true}}) {
		t.Fatal("deadline lost the change", err)
	}
	alias := m
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			if err := alias.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if _, err := m.Poll(t.Context(), record.Expected, nil); !errors.Is(err, ErrMonitor) {
		t.Fatal("closed copy remained active")
	}
	if _, err := files.Stat(loc.Name); err != nil {
		t.Fatal(err)
	}
}

func TestBoundMonitorClockAfterRestart(t *testing.T) {
	for _, bound := range []bool{false, true} {
		for _, at := range []string{"before proposal", "exact proposal", "after expiry"} {
			name := "descriptor"
			if bound {
				name = "location"
			}
			t.Run(name+"/"+at, func(t *testing.T) {
				start := auditFixtureCursor()
				log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 12})
				files, parent, loc, record, cursor := approvedLocation(t, log)
				var m Monitor
				var err error
				if bound {
					m, err = NewBoundMonitor(parent, loc, record, log, cursor)
				} else {
					root, e := files.Open(loc.Name)
					if e != nil {
						t.Fatal(e)
					}
					m, err = NewMonitor(root, record, log, cursor)
					if e = root.Close(); e != nil {
						t.Fatal(e)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = m.Close() }()
				now := record.Authority.From.Add(time.Hour)
				switch at {
				case "before proposal":
					now = now.Add(-time.Nanosecond)
				case "after expiry":
					now = now.Add(ApprovalLifetime + time.Second)
				}
				m.state.now = func() time.Time { return now }
				out, err := m.Poll(t.Context(), record.Expected, nil)
				f := approvalFixture{log: log, auth: record.Authority}
				if at == "before proposal" {
					if !errors.Is(err, ErrStale) || out.Scanned || out.Complete || !out.Stale || out.PrivateFiles() != nil || out.ObservationSHA256 != "" || !out.NextScan.IsZero() {
						t.Fatal("pre-proposal result escaped", err)
					}
					f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale", "fim_incomplete")
					return
				}
				if err != nil || !out.Complete || !out.Stale || len(out.Changes) != 0 {
					t.Fatal("valid restart refused", err)
				}
				f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale", "fim_match")
			})
		}
	}
}
