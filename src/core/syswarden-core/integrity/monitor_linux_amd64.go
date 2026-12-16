package integrity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

// ScanInterval is the maximum interval between scan starts. The caller must
// schedule Poll at or before NextScan and retain the independent journal anchor.
const ScanInterval = time.Minute

var (
	ErrMonitor = errors.New("integrity monitor unavailable")
	ErrStale   = errors.New("integrity checkpoint or clock is stale")
)

// BaselineRecord binds the private approval to two independently trusted heads.
type BaselineRecord struct {
	Document, Signature []byte
	Authority           Authority
	Before, Expected    Head
}

// Change indexes the operator-approved selection without repeating a path.
// Missing includes renames away from the approved path. It makes no claim
// about what happened to the inode or which process caused the change.
type Change struct {
	Index                                int
	Missing, Replaced, Content, Metadata bool
}

// Observation describes this call only. An idle poll has Scanned=false and
// Complete=false. Stale reports a gap even if the current scan succeeded.
type Observation struct {
	Head                                          Head
	Cursor                                        contracts.JournalCursor
	Hints                                         Hints
	ScanOnly, Stale, Scanned, Complete            bool
	Started, Finished, NextScan                   time.Time
	Changes                                       []Change
	ObservationSHA256, Manager, TransactionSHA256 string
	privateFiles                                  []File
}

// PrivateFiles returns a copy of the complete selection after an acknowledged
// comparison. Keep these records private for historical verification. Idle
// polls and failed or incomplete comparisons return nil.
func (o Observation) PrivateFiles() []File {
	return slices.Clone(o.privateFiles)
}

// Monitor copies share one lock, root, notification queue and audit cursor.
type Monitor struct{ state *monitorState }

type notificationSource interface {
	drain() (Hints, error)
	close() error
}

// Keep the monotonic reading of time.Now for elapsed time as well as UTC.
// Either clock can force a scan. Wall time alone can hide a delay after a
// clock correction. Monotonic time alone can miss suspension on Linux.
type scanTime struct{ raw, wall time.Time }

func scanInstant(at time.Time) scanTime { return scanTime{raw: at, wall: at.UTC()} }

func (at scanTime) reversed(last scanTime) bool {
	return at.raw.Before(last.raw) || at.wall.Before(last.wall)
}

func (at scanTime) reached(deadline scanTime) bool {
	return !at.raw.Before(deadline.raw) || !at.wall.Before(deadline.wall)
}

func (at scanTime) late(deadline scanTime) bool {
	return at.raw.After(deadline.raw) || at.wall.After(deadline.wall)
}

type monitorState struct {
	mu            sync.Mutex
	root          *os.File
	scope         Scope
	operator      ed25519.PublicKey
	head          Head
	files         []File
	log           *journal.Segment
	cursor        contracts.JournalCursor
	watch         notificationSource
	now           func() time.Time
	last, due     scanTime
	retry, failed bool
}

// NewMonitor verifies the approved record before installing any watches.
// The caller owns exclusive use and recovery of the supplied journal. The
// monitor owns its own root descriptor and must be closed even after failure.
func NewMonitor(root *os.File, record BaselineRecord, log *journal.Segment, cursor contracts.JournalCursor) (Monitor, error) {
	a := record.Authority
	s, err := VerifyBaseline(record.Document, record.Signature, a, record.Before, record.Expected)
	if err != nil {
		return Monitor{}, err
	}
	if log == nil || cursor.Identity != a.Scope.Identity {
		return Monitor{}, ErrAudit
	}
	if _, err := contracts.ScanEventJournal(nil, contracts.JournalReadContext{Start: cursor, MaxBytes: 1, MaxFrames: 1}); err != nil {
		return Monitor{}, errors.Join(ErrAudit, err)
	}
	fd, base, err := duplicateRoot(root)
	if err != nil {
		return Monitor{}, err
	}
	dir := os.NewFile(uintptr(fd), "integrity.root")
	if captureIdentity(base) != a.Scope.Root {
		return Monitor{}, errors.Join(ErrCaptureScope, dir.Close())
	}
	scope := a.Scope
	scope.Paths = slices.Clone(scope.Paths)
	return Monitor{&monitorState{root: dir, scope: scope, operator: bytes.Clone(a.PublicKey), head: record.Expected,
		files: s.Files, log: log, cursor: cursor, now: time.Now}}, nil
}

func (st *monitorState) dropWatch() error {
	if st.watch == nil {
		return nil
	}
	err := st.watch.close()
	st.watch = nil
	return err
}

func (m Monitor) Close() error {
	st := m.state
	if st == nil {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.root == nil {
		return nil
	}
	err := errors.Join(st.dropWatch(), st.root.Close())
	st.root = nil
	return err
}

// Poll serializes one bounded drain and at most one full comparison. Resolve
// the current protected head separately on every call. Do not initialize a
// new history to resolve a lost head, clock discontinuity or uncertain write.
func (m Monitor) Poll(ctx context.Context, current Head, proof *PackageEvidence) (Observation, error) {
	st := m.state
	if st == nil {
		return Observation{}, ErrMonitor
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.root == nil || st.failed {
		return Observation{}, ErrMonitor
	}
	start := scanInstant(st.now())
	out := Observation{Head: st.head, Manager: "unknown", NextScan: st.due.wall, Cursor: st.cursor}
	if current != st.head || start.reversed(st.last) || start.wall.IsZero() {
		out.Stale = true
		out.NextScan = time.Time{}
		st.failed = true
		return st.publish(out, start.wall, ErrStale)
	}
	st.last = start
	if st.watch != nil {
		h, err := st.watch.drain()
		if err != nil {
			h.Invalidated = true
		}
		out.Hints = h
	}
	out.ScanOnly = st.watch == nil
	out.Stale = st.due.wall.IsZero() || start.late(st.due)
	if !st.retry && !start.reached(st.due) && !out.Hints.Dirty && !out.Hints.Invalidated && !out.Hints.Overflow {
		return out, nil
	}
	if out.Hints.Invalidated || out.Hints.Overflow {
		if err := st.dropWatch(); err != nil {
			st.failed = true
			out.ScanOnly = true
			out.NextScan = time.Time{}
			return st.publish(out, start.wall, errors.Join(ErrMonitor, err))
		}
	}
	if st.watch == nil && ctx != nil && ctx.Err() == nil {
		if watch, err := openNotifications(st.root, st.scope); err == nil {
			st.watch = watch
		}
	}
	out.ScanOnly = st.watch == nil
	out.Scanned = true
	out.Started = start.wall
	_, files, err := captureSelection(ctx, st.root, st.scope.Paths, st.scope.Root, readCapture, true)
	finish := scanInstant(st.now())
	out.Finished = finish.wall
	deadline := scanInstant(start.raw.Add(ScanInterval))
	if finish.reversed(start) || finish.reached(deadline) {
		st.failed = finish.reversed(start)
		out.Stale = true
		err = errors.Join(err, ErrStale)
	}
	st.last = finish
	st.retry = err != nil
	if err != nil {
		out.NextScan = time.Time{}
		return st.publish(out, out.Finished, err)
	}
	out.Complete = true
	out.privateFiles = files
	out.Changes = compareFiles(st.files, files)
	out.ObservationSHA256 = observationDigest(st.head, files)
	if len(out.Changes) > 0 {
		out.Manager, out.TransactionSHA256 = attributeChange(proof, st.scope, st.head, out.ObservationSHA256, out.Finished, st.operator)
	}
	st.due = deadline
	out.NextScan = deadline.wall
	return st.publish(out, out.Finished, nil)
}

func compareFiles(approved, actual []File) []Change {
	var changes []Change
	for i, got := range actual {
		want := approved[i]
		if got == want {
			continue
		}
		change := Change{Index: i, Missing: got.Inode == ""}
		if !change.Missing {
			change.Replaced = want.Device != got.Device || want.Inode != got.Inode
			change.Content = want.Size != got.Size || want.SHA256 != got.SHA256
			change.Metadata = want.Mode != got.Mode || want.UID != got.UID || want.GID != got.GID || want.XAttrsSHA256 != got.XAttrsSHA256
		}
		changes = append(changes, change)
	}
	return changes
}

// Both inputs are already bounded and validated. The exact predecessor
// commits to all approved fields. Include unchanged observations as well.
func observationDigest(head Head, files []File) string {
	data, _ := json.Marshal(files)
	return fingerprint(append([]byte("syswarden/integrity/observation/v1\x00"+head.RecordSHA256), data...))
}

// Publish loss signals independently of the current comparison. A partial
// append may leave evidence in the journal. Never return an acknowledged
// position or a usable observation after an uncertain append.
func (st *monitorState) publish(out Observation, at time.Time, cause error) (Observation, error) {
	unknown := contracts.Field{State: contracts.Unavailable}
	record := func(code, ref string, attr contracts.Field) error {
		next, err := appendIntegrityEvent(st.log, st.cursor, at, code, ref, attr)
		if err != nil {
			st.failed = true
			return errors.Join(cause, ErrAudit, err)
		}
		st.cursor = next
		return nil
	}
	for _, signal := range []struct {
		active bool
		code   string
	}{
		{out.Stale, "fim_stale"}, {out.Hints.Overflow, "fim_overflow"}, {out.Hints.Invalidated, "fim_invalidated"}, {out.ScanOnly, "fim_scan_only"},
	} {
		if signal.active {
			if err := record(signal.code, st.head.RecordSHA256, unknown); err != nil {
				return Observation{}, err
			}
		}
	}
	if out.Complete {
		code := "fim_match"
		attr := unknown
		if len(out.Changes) > 0 {
			code = "fim_drift"
			if out.TransactionSHA256 != "" {
				attr = contracts.Field{State: contracts.Present, Value: out.Manager + "." + out.TransactionSHA256}
			}
		}
		if err := record(code, out.ObservationSHA256, attr); err != nil {
			return Observation{}, err
		}
	} else if err := record("fim_incomplete", st.head.RecordSHA256, unknown); err != nil {
		return Observation{}, err
	}
	out.Cursor = st.cursor
	return out, cause
}
