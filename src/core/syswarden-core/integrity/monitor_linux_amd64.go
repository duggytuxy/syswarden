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
// HistoryFull marks the last acknowledged group of a restarted generation.
// JournalFull means even the smallest next group cannot fit in this
// restart writer. Either flag requires closure and independent review.
type Observation struct {
	Head                                          Head
	Cursor                                        contracts.JournalCursor
	Hints                                         Hints
	ScanOnly, Stale, Scanned, Complete            bool
	HistoryFull, JournalFull                      bool
	Started, Finished, NextScan                   time.Time
	Changes                                       []Change
	ObservationSHA256, Manager, TransactionSHA256 string
	privateFiles                                  []File
	receipt                                       scanReceipt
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
	binding       *rootBinding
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
	remaining     int            // Only a verified restart establishes a generation budget.
	capacity      journal.Limits // Unused space in a dedicated restart writer.
}

// NewMonitor verifies the approved record before installing any watches.
// The caller owns exclusive use and recovery of the supplied journal. The
// monitor owns its own root descriptor and must be closed even after failure.
func NewMonitor(root *os.File, record BaselineRecord, log *journal.Segment, cursor contracts.JournalCursor) (Monitor, error) {
	return newMonitor(root, nil, record, log, cursor)
}

// NewBoundMonitor also checks the directory entry under an independently
// trusted parent. The caller retains the parent and must keep the policy,
// mount namespace and journal under exclusive custody. Close all monitors.
func NewBoundMonitor(parent *os.File, location Location, record BaselineRecord, log *journal.Segment, cursor contracts.JournalCursor) (Monitor, error) {
	return NewChainedMonitor(parent, LocationChain{location}, record, log, cursor)
}

// NewChainedMonitor requires every enrolled directory to remain in place.
// An empty chain cannot select descriptor-only mode. The same custody and
// closure requirements apply as for NewBoundMonitor.
func NewChainedMonitor(parent *os.File, chain LocationChain, record BaselineRecord, log *journal.Segment, cursor contracts.JournalCursor) (Monitor, error) {
	return newMonitor(parent, &chain, record, log, cursor)
}

func newMonitor(root *os.File, chain *LocationChain, record BaselineRecord, log *journal.Segment, cursor contracts.JournalCursor) (Monitor, error) {
	a := record.Authority
	s, err := VerifyBaseline(record.Document, record.Signature, a, record.Before, record.Expected)
	if err != nil {
		return Monitor{}, err
	}
	if err := verifyAudit(log, cursor, a.Scope.Identity); err != nil {
		return Monitor{}, err
	}
	var dir *os.File
	var binding *rootBinding
	if chain != nil {
		binding, dir, err = openLocation(root, *chain, a.Scope)
		if err != nil {
			return Monitor{}, err
		}
	} else {
		fd, base, err := duplicateRoot(root)
		if err != nil {
			return Monitor{}, err
		}
		dir = os.NewFile(uintptr(fd), "integrity.root")
		if captureIdentity(base) != a.Scope.Root {
			return Monitor{}, errors.Join(ErrCaptureScope, dir.Close())
		}
	}
	// A first comparison after a restart must be eligible for historical
	// verification. Approval expiry limits signing, not later observation.
	issued, _, _ := s.times()
	return monitorFromApproval(dir, binding, record, s, log, cursor, issued), nil
}

func monitorFromApproval(dir *os.File, binding *rootBinding, record BaselineRecord, s Statement, log *journal.Segment, cursor contracts.JournalCursor, floor time.Time) Monitor {
	a := record.Authority
	scope := a.Scope
	scope.Paths = slices.Clone(scope.Paths)
	return Monitor{&monitorState{binding: binding, root: dir, scope: scope, operator: bytes.Clone(a.PublicKey), head: record.Expected,
		files: s.Files, log: log, cursor: cursor, now: time.Now, last: scanInstant(floor)}}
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
	if st.binding != nil {
		err = errors.Join(err, st.binding.close())
	}
	return err
}

// A stale descriptor can still return every approved file after a
// rename. Never convert a lost directory binding to a match or a missing
// file. Only a fresh monitor can resume after independent reconciliation.
func (st *monitorState) lostLocation(out Observation, at time.Time) (Observation, error) {
	st.failed = true
	out.Stale = true
	out.Hints.Invalidated = true
	out.NextScan = time.Time{}
	return st.publish(out, at, errors.Join(ErrStale, ErrCaptureChanged))
}

// Poll serializes bounded drains and at most one full comparison. Resolve
// the current protected head separately on every call. Do not initialize a
// new history to resolve a lost head, clock discontinuity or uncertain write.
func (m Monitor) Poll(ctx context.Context, current Head, proof *PackageEvidence) (Observation, error) {
	return m.poll(ctx, current, proof, false)
}

// Reconcile starts one full comparison even without a notification. A
// trusted scheduler can reserve time before NextScan for wakeup and I/O.
// Rate-limit calls and reserve journal capacity. The same authorization,
// deadline, recovery and acknowledgement rules apply as for Poll.
func (m Monitor) Reconcile(ctx context.Context, current Head, proof *PackageEvidence) (Observation, error) {
	return m.poll(ctx, current, proof, true)
}

func (m Monitor) poll(ctx context.Context, current Head, proof *PackageEvidence, scheduled bool) (Observation, error) {
	st := m.state
	if st == nil {
		return Observation{}, ErrMonitor
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.root == nil || st.failed {
		return Observation{}, ErrMonitor
	}
	entered := scanInstant(st.now())
	out := Observation{Head: st.head, Manager: "unknown", NextScan: st.due.wall, Cursor: st.cursor}
	if current != st.head || entered.reversed(st.last) || entered.wall.IsZero() {
		out.Stale = true
		out.NextScan = time.Time{}
		st.failed = true
		return st.publish(out, entered.wall, ErrStale)
	}
	// Even if the directory is already detached, preserve pending
	// loss signals from the bounded queue without reading any files.
	detached := st.binding != nil && st.binding.check() != nil
	if st.watch != nil {
		h, err := st.watch.drain()
		if err != nil {
			h.Invalidated = true
		}
		out.Hints = h
	}
	out.ScanOnly = st.watch == nil
	if detached || st.binding != nil && st.binding.check() != nil {
		return st.lostLocation(out, entered.wall)
	}
	// Draining a watch can overlap a custody change. An idle result also
	// carries a cursor and deadline, even though no Append will check them.
	if err := verifyAudit(st.log, st.cursor, st.scope.Identity); err != nil {
		st.failed = true
		return Observation{}, err
	}
	// A scheduled comparison, retry or dirty hint can also start late.
	// Sample both clocks after the drain and writer check on every path.
	start := scanInstant(st.now())
	if start.reversed(entered) {
		out.Stale = true
		out.NextScan = time.Time{}
		st.failed = true
		return st.publish(out, start.wall, ErrStale)
	}
	st.last = start
	if !scheduled && !st.retry && !start.reached(st.due) && !out.Hints.Dirty && !out.Hints.Invalidated && !out.Hints.Overflow {
		return out, nil
	}
	out.Stale = st.due.wall.IsZero() || start.late(st.due)
	if out.Hints.Invalidated || out.Hints.Overflow {
		if err := st.dropWatch(); err != nil {
			st.failed = true
			out.ScanOnly = true
			out.NextScan = time.Time{}
			return st.publish(out, start.wall, errors.Join(ErrMonitor, err))
		}
	}
	// Do not open a new watch or read any file if the drain and writer
	// check already consumed this call's entire work budget.
	deadline := scanInstant(entered.raw.Add(ScanInterval))
	if start.reached(deadline) {
		out.Stale = true
		out.ScanOnly = st.watch == nil
		out.NextScan = time.Time{}
		st.retry = true
		return st.publish(out, start.wall, ErrStale)
	}
	if st.watch == nil && ctx != nil && ctx.Err() == nil {
		if watch, err := openNotifications(st.root, st.scope); err == nil {
			st.watch = watch
		}
	}
	out.ScanOnly = st.watch == nil
	out.Scanned = true
	out.Started = start.wall
	_, files, err := captureSelection(ctx, st.root, st.scope.Paths, st.scope.Root, st.binding.readCapture, true)
	// A selected change or loss can arrive while a different file is
	// being read. Charge the final drain to the same scan deadline.
	if late := st.afterCapture(&out); late != nil {
		err = errors.Join(err, late)
	}
	// Include the final lookup in the scan budget, even on capture
	// failure. Do not retain file rows or attribution before it succeeds.
	detached = st.binding != nil && st.binding.check() != nil
	finish := scanInstant(st.now())
	out.Finished = finish.wall
	if detached {
		return st.lostLocation(out, out.Finished)
	}
	if finish.reversed(start) || finish.reached(deadline) {
		st.failed = st.failed || finish.reversed(start)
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
	st.due = scanInstant(start.raw.Add(ScanInterval))
	out.NextScan = st.due.wall
	return st.publish(out, out.Finished, nil)
}

// Do not acknowledge a comparison behind a newly observed change. Keep
// earlier loss signals, consume at most one further batch and leave retry
// to the caller. A detached watch must be replaced before the next scan.
func (st *monitorState) afterCapture(out *Observation) error {
	if st.watch == nil {
		return nil
	}
	h, err := st.watch.drain()
	if err != nil {
		h.Invalidated = true
	}
	if !h.Dirty && !h.Overflow && !h.Invalidated {
		return nil
	}
	out.Hints.Dirty = true
	out.Hints.Overflow = out.Hints.Overflow || h.Overflow
	out.Hints.Invalidated = out.Hints.Invalidated || h.Invalidated
	if h.Overflow || h.Invalidated {
		out.ScanOnly = true
		if closeErr := st.dropWatch(); closeErr != nil {
			st.failed = true
			return errors.Join(ErrMonitor, closeErr)
		}
	}
	return errors.Join(ErrCaptureChanged, err)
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

type scanEvent struct {
	code, ref string
	attr      contracts.Field
}

// Preserve warning order and exactly one terminal event per group.
func (out Observation) events() []scanEvent {
	unknown := contracts.Field{State: contracts.Unavailable}
	group := make([]scanEvent, 0, 5)
	for _, signal := range []struct {
		active bool
		code   string
	}{
		{out.Stale, "fim_stale"}, {out.Hints.Overflow, "fim_overflow"}, {out.Hints.Invalidated, "fim_invalidated"}, {out.ScanOnly, "fim_scan_only"},
	} {
		if signal.active {
			group = append(group, scanEvent{signal.code, out.Head.RecordSHA256, unknown})
		}
	}
	terminal := scanEvent{"fim_incomplete", out.Head.RecordSHA256, unknown}
	if out.Complete {
		terminal = scanEvent{"fim_match", out.ObservationSHA256, unknown}
		if len(out.Changes) > 0 {
			terminal.code = "fim_drift"
			if out.TransactionSHA256 != "" {
				terminal.attr = contracts.Field{State: contracts.Present, Value: out.Manager + "." + out.TransactionSHA256}
			}
		}
	}
	return append(group, terminal)
}

// Publish loss signals independently of the current comparison. A partial
// append may leave evidence in the journal. Never return an acknowledged
// position or a usable observation after an uncertain append.
func (st *monitorState) publish(out Observation, at time.Time, cause error) (Observation, error) {
	group := out.events()
	if st.remaining > 0 {
		left, err := fitRestartGroup(st.capacity, st.cursor, at, group)
		if err != nil {
			st.failed = true
			return Observation{}, errors.Join(cause, ErrAudit, err)
		}
		st.capacity = left
	}
	start := st.cursor
	var terminal []byte
	for _, event := range group {
		next, payload, err := writeIntegrityEvent(st.log, st.cursor, at, event.code, event.ref, event.attr)
		if err != nil {
			st.failed = true
			return Observation{}, errors.Join(cause, ErrAudit, err)
		}
		st.cursor, terminal = next, payload
	}
	out.Cursor = st.cursor
	out.receipt = acknowledgedScan(start, out, at, terminal)
	// Charge the whole group once, including a terminal fim_incomplete.
	// Idle calls and failed appends never reach this point.
	if st.remaining > 0 {
		st.remaining--
		out.HistoryFull = st.remaining == 0
		// A match with no warnings and a whole-second timestamp is
		// the smallest next group. Never advertise an impossible poll.
		minimum := Observation{Complete: true, ObservationSHA256: st.head.RecordSHA256}
		_, err := fitRestartGroup(st.capacity, st.cursor, time.Unix(0, 0), minimum.events())
		out.JournalFull = err != nil
		if out.HistoryFull || out.JournalFull {
			st.failed = true
			out.NextScan = time.Time{}
		}
	}
	return out, cause
}
