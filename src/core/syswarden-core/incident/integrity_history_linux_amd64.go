//go:build linux && amd64

package incident

import (
	"bytes"
	"reflect"
	"slices"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
	"syswarden-core/observation"
)

// MaxIntegrityPoints bounds the number of independent proofs, private
// snapshots and signed journal replays performed under one read lease.
const MaxIntegrityPoints = 4

// MaxIntegrityTimelineSignals limits the ordered prefix per interval. A
// full history has at most three intervals. All signals still count.
const MaxIntegrityTimelineSignals = 32

// IntegrityHistoryGrant authorizes the ordered selections and the intervals
// between them. Outer counts and ordered inner signals each need separate
// permission. A complete scan audit requires both permissions and separate
// authority for all groups, including those outside the selected interval.
type IntegrityHistoryGrant struct {
	AllowEdges     bool                 `json:"-"`
	AllowHistory   bool                 `json:"-"`
	AllowScanAudit bool                 `json:"-"`
	AllowTimeline  bool                 `json:"-"`
	Pages          []IntegrityPageGrant `json:"-"`
}

// IntegritySignals counts reported native monitor signals, never lost
// events or a duration. Several signals can refer to the same interruption.
type IntegritySignals struct {
	Stale, Overflow, Invalidated, ScanOnly, Incomplete int `json:"-"`
}

func integritySignals(r v5.IntegrityReview) IntegritySignals {
	return IntegritySignals{r.Stale, r.Overflow, r.Invalidated, r.ScanOnly, r.Incomplete}
}

// IntegrityWindowEdges describes signals in the same authenticated window
// outside the selection. Counts can span other, unreviewed comparisons.
type IntegrityWindowEdges struct {
	Before, After IntegritySignals `json:"-"`
}

// IntegritySignal describes a native report at its authenticated position.
// ReferencesBaseline means its reference equals the approved record digest.
// A different reference says nothing about the validity of any other record.
type IntegritySignal struct {
	Sequence           uint64 `json:"-"`
	Code               string `json:"-"`
	ReferencesBaseline bool   `json:"-"`
}

// IntegritySignalTimeline covers the open interval between two verified
// comparisons. Omitted counts later signals beyond the ordered prefix.
type IntegritySignalTimeline struct {
	After, Before uint64            `json:"-"`
	Signals       []IntegritySignal `json:"-"`
	Omitted       int               `json:"-"`
}

func (t *IntegritySignalTimeline) record(s IntegritySignal) {
	if len(t.Signals) == MaxIntegrityTimelineSignals {
		t.Omitted++
		return
	}
	t.Signals = append(t.Signals, s)
}

// IntegrityHistory is private. Between[i] counts only signals strictly
// between Reviews[i] and Reviews[i+1]. Timeline[i], when authorized, covers
// that same interval. The reviews still carry the full window totals.
// No comparison attests to the contents of a gap.
type IntegrityHistory struct {
	Edges    *IntegrityWindowEdges     `json:"-"` // nil without separate disclosure authority
	Timeline []IntegritySignalTimeline `json:"-"` // nil without separate disclosure authority
	Scans    []integrity.ScanReport    `json:"-"` // nil without a complete scan audit
	Reviews  []v5.IntegrityReview      `json:"-"`
	Between  []IntegritySignals        `json:"-"`
	Until    int64                     `json:"-"`
	gaps     *observation.FileGaps
}

// FileCoverage requires a complete scan audit. Resolve the assessment
// independently for this node and window. Honor the same read lease,
// revocation and deadline as the history on every use.
func (h IntegrityHistory) FileCoverage(a observation.Assessment) (observation.Disposition, observation.NativeSources, bool) {
	if h.gaps == nil {
		return "", observation.NativeSources{}, false
	}
	return a.CoverageWithFileGaps(*h.gaps)
}

// ReviewIntegrityHistory requires two to four consecutive native comparisons
// from one authenticated window. Keep the publication and input lease stable
// and resolve all audience, key and revocation checks together on every call.
func ReviewIntegrityHistory(points []IntegrityPoint, resolve func() (IntegrityHistoryGrant, error)) (IntegrityHistory, error) {
	return compareIntegrity(points, resolve, true)
}

// A comparison must not silently change the expected sources, even when
// both inventories have the same number of missing sources.
func sameSources(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !validIdentifier(a[i]) || !validIdentifier(b[i]) {
			return false
		}
	}
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// Keep each authorized copy of a publication and every borrowed input
// stable even while replaying another page.
type integritySelection struct {
	points, saved []IntegrityPoint
	journals      []func() bool
	grants        []IntegrityPageGrant
	last          time.Time
}

func pinIntegritySelection(points []IntegrityPoint) *integritySelection {
	if len(points) < 2 || len(points) > MaxIntegrityPoints {
		return nil
	}
	selection := &integritySelection{points: points}
	roles := make(integrityKeyRoles)
	for i, p := range points {
		if len(p.Proof) == 0 || len(p.Proof) > capsule.MaxBytes || !roles.accept(p.Publication, p.Trust) {
			return nil
		}
		pub, trust, sameJournal := p.Publication.pageSnapshot(p.Trust)
		if sameJournal == nil || i > 0 && !sameSources(selection.saved[0].Publication.Plan.RequiredNativeSources, pub.Plan.RequiredNativeSources) {
			return nil
		}
		selection.journals = append(selection.journals, sameJournal)
		selection.saved = append(selection.saved, IntegrityPoint{Publication: pub, Proof: bytes.Clone(p.Proof), Trust: trust})
	}
	return selection
}

// A zero boundary requires one common publication. Only the replacement
// reader can authorize a different publication after a specified index.
func (s *integritySelection) accept(next []IntegrityPageGrant, boundary int) bool {
	if len(next) != len(s.saved) || !reflect.DeepEqual(s.points, s.saved) {
		return false
	}
	now := next[0].Permit.Now.UTC()
	if now.Before(s.last) {
		return false
	}
	for i, g := range next {
		if !s.journals[i]() || !now.Equal(g.Permit.Now.UTC()) || !g.Permit.current(s.saved[i].Trust, DisplayPrivate) ||
			now.Unix() >= g.ValidUntil || g.ProofSHA256 != proofSHA256(s.saved[i].Proof) {
			return false
		}
		if s.grants != nil {
			prior := s.grants[i]
			prior.Permit.Now = g.Permit.Now
			if g != prior {
				return false
			}
		}
		for j, earlier := range next[:i] {
			if !compatiblePages(earlier, g, j < boundary && i >= boundary) {
				return false
			}
		}
	}
	s.grants, s.last = slices.Clone(next), now
	return true
}

func (s *integritySelection) page(i int, refresh func() bool) (v5.IntegrityPage, integrityReplay, error) {
	p := s.saved[i]
	var replay integrityReplay
	result, err := p.Publication.page(p.Proof, func() (IntegrityPageGrant, error) {
		if !refresh() {
			return IntegrityPageGrant{}, ErrIntegrityRead
		}
		return s.grants[i], nil
	}, p.Trust, &replay)
	if err != nil {
		return v5.IntegrityPage{}, integrityReplay{}, ErrIntegrityRead
	}
	page, err := v5.DecodeIntegrityPage(result.Frame)
	return page, replay, err
}

func compareIntegrity(points []IntegrityPoint, resolve func() (IntegrityHistoryGrant, error), consecutive bool) (IntegrityHistory, error) {
	if resolve == nil {
		return IntegrityHistory{}, ErrIntegrityRead
	}
	selection := pinIntegritySelection(points)
	if selection == nil {
		return IntegrityHistory{}, ErrIntegrityRead
	}
	var allowEdges, allowTimeline, allowAudit bool
	refresh := func() bool {
		next, err := resolve()
		if err != nil || !next.AllowHistory || next.AllowScanAudit && (!consecutive || !next.AllowEdges || !next.AllowTimeline) {
			return false
		}
		if selection.grants != nil && (next.AllowEdges != allowEdges || next.AllowTimeline != allowTimeline || next.AllowScanAudit != allowAudit) {
			return false
		}
		allowEdges, allowTimeline, allowAudit = next.AllowEdges, next.AllowTimeline, next.AllowScanAudit
		return selection.accept(next.Pages, 0)
	}

	saved := selection.saved
	var out IntegrityHistory
	for i := range saved {
		page, replay, err := selection.page(i, refresh)
		if err != nil {
			return IntegrityHistory{}, ErrIntegrityRead
		}
		if i == 0 {
			out.Until = page.Until
		} else {
			a, b := out.Reviews[i-1], page.Review
			if a.IncidentSHA256 != b.IncidentSHA256 || a.Sequence >= b.Sequence || a.Files != b.Files ||
				a.MissingSources != b.MissingSources || integritySignals(a) != integritySignals(b) {
				return IntegrityHistory{}, ErrIntegrityRead
			}
			if consecutive {
				if replay.previous != a.Sequence {
					return IntegrityHistory{}, ErrIntegrityRead
				}
				out.Between = append(out.Between, replay.between)
				if allowTimeline {
					replay.timeline.After, replay.timeline.Before = a.Sequence, b.Sequence
					out.Timeline = append(out.Timeline, replay.timeline)
				}
			}
			out.Until = min(out.Until, page.Until)
		}
		if consecutive && allowEdges {
			if i == 0 {
				out.Edges = &IntegrityWindowEdges{Before: replay.before}
			}
			if i == len(saved)-1 {
				out.Edges.After = replay.after
			}
		}
		out.Reviews = append(out.Reviews, page.Review)
		if allowAudit && i == len(saved)-1 {
			if err := out.auditScans(saved, replay.window.Data); err != nil {
				return IntegrityHistory{}, ErrIntegrityRead
			}
		}
	}
	if !refresh() || selection.last.Unix() >= out.Until {
		return IntegrityHistory{}, ErrIntegrityRead
	}
	return out, nil
}

// Reuse the last authenticated window after all page proofs succeeded.
// The final joint authorization still runs after this bounded replay.
func (h *IntegrityHistory) auditScans(points []IntegrityPoint, window []byte) error {
	p := points[len(points)-1].Publication
	inputs := make([]integrity.AuditComparison, len(points))
	for i, point := range points {
		e := point.Publication.Evidence
		inputs[i] = integrity.AuditComparison{Sequence: h.Reviews[i].Sequence, Files: e.Files, Package: e.Package}
	}
	trust := p.Plan.Trust
	scans, err := integrity.VerifyAuditWindow(p.Evidence.Approval, trust.Source.Anchor.Cursor, trust.ExpectedNext.Cursor, window, inputs)
	if err != nil {
		return err
	}
	h.Scans = scans
	// All native warnings now belong to this approval. Save independent
	// flags so edits to display rows cannot clear a verified interruption.
	var gaps observation.FileGaps
	for _, scan := range scans {
		gaps.Stale = gaps.Stale || scan.Stale
		gaps.Overflow = gaps.Overflow || scan.Overflow
		gaps.Invalidated = gaps.Invalidated || scan.Invalidated
		gaps.ScanOnly = gaps.ScanOnly || scan.ScanOnly
		gaps.Incomplete = gaps.Incomplete || !scan.Complete
	}
	h.gaps = &gaps
	return nil
}

func compatiblePages(a, b IntegrityPageGrant, replacement bool) bool {
	x, y := a.Permit.Expected, b.Permit.Expected
	return a.ScopeSHA256 == b.ScopeSHA256 &&
		a.ProofSHA256 != b.ProofSHA256 && x.SelectionSHA256 != y.SelectionSHA256 &&
		x.Identity == y.Identity && x.EventSHA256 != y.EventSHA256 &&
		(x.JournalSHA256 != y.JournalSHA256) == replacement &&
		(x.BaselineSHA256 != y.BaselineSHA256) == replacement
}
