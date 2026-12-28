package incident

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
	"syswarden-core/journal"
)

var ErrIntegrityRead = errors.New("historical integrity review unavailable")

// IntegrityPlan selects one comparison and one incident. Obtain the pins,
// protected journal anchors, source inventory and approved record digest
// independently of the untrusted claims, files and publication being read.
type IntegrityPlan struct {
	Trust                 v5.JournalExportContext
	Event                 v5.IncidentRecordReference
	BaselineSHA256        string
	RequiredNativeSources []string
	Expected              []Pin
}

// IntegrityAccess is resolved independently for every private read. A pin
// identifies a selection, never a permission or a replacement for revocation.
type IntegrityAccess struct {
	Authorized      bool
	SelectionSHA256 string
	Now, ValidUntil time.Time
}

// IntegrityEvidence is private. Resolve baseline authority and both heads,
// witness authority and authenticated supplemental records separately. Do
// not mutate any input while a review is being built.
type IntegrityEvidence struct {
	Approval integrity.BaselineRecord    `json:"-"`
	Files    []integrity.File            `json:"-"`
	Package  *integrity.PackageEvidence  `json:"-"`
	Claims   [][]byte                    `json:"-"`
	Records  []v5.ResolvedIncidentRecord `json:"-"`
}

func (p IntegrityPlan) input() Input {
	return Input{
		Identity:              p.Trust.Source.Anchor.Cursor.Identity,
		Segment:               Segment{Context: p.Trust.Source, Expected: p.Trust.ExpectedNext},
		RequiredNativeSources: p.RequiredNativeSources, Expected: p.Expected,
	}
}

// SelectionSHA256 is for the independent plan issuer. The checkpoint digest
// commits to the previous checkpoint and the exact range of frames. Consult
// the current key and access policies separately for each read.
func (p IntegrityPlan) SelectionSHA256() (string, error) {
	in := p.input()
	if err := in.checkLimits(); err != nil {
		return "", err
	}
	_, sources, err := in.plan()
	if err != nil || !sources["syswarden.integrity"] || !validPin(p.Event, v5.EventSchema) ||
		!validDigest(p.BaselineSHA256) || !validDigest(in.Segment.Expected.PreviousSHA256) ||
		in.Segment.Expected.Cursor.Identity != in.Identity || len(p.Trust.Source.Authority.PublicKey) != ed25519.PublicKeySize {
		return "", ErrInvalidPlan
	}
	pins := slices.Clone(p.Expected)
	for _, pin := range pins {
		if pin.IncidentID != pins[0].IncidentID {
			return "", ErrInvalidPlan
		}
	}
	slices.SortFunc(pins, func(a, b Pin) int { return strings.Compare(a.RelationID, b.RelationID) })
	ids := slices.Clone(p.RequiredNativeSources)
	slices.Sort(ids)
	signer := sha256.Sum256(p.Trust.Source.Authority.PublicKey)
	plan, err := json.Marshal(struct {
		Identity   v5.NodeIdentity            `json:"identity"`
		Signer     string                     `json:"signer"`
		Checkpoint string                     `json:"checkpoint"`
		Event      v5.IncidentRecordReference `json:"event"`
		Baseline   string                     `json:"baseline"`
		Sources    []string                   `json:"sources"`
		Pins       []Pin                      `json:"pins"`
	}{in.Identity, hex.EncodeToString(signer[:]), in.Segment.Expected.PreviousSHA256, p.Event, p.BaselineSHA256, ids, pins})
	if err != nil {
		return "", ErrInvalidPlan
	}
	return reviewDigest("selection", string(plan)), nil
}

func reviewDigest(purpose string, parts ...string) string {
	sum := sha256.Sum256([]byte("syswarden/integrity-review/" + purpose + "/v1\x00" + strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// ReviewPublishedIntegrity produces only a private, bounded frame. Its
// caller must authorize disclosure of the whole frame, including aggregate
// signals from the selected journal window. It never advances an anchor.
func ReviewPublishedIntegrity(directory *os.File, name string, access IntegrityAccess, plan IntegrityPlan, evidence IntegrityEvidence) ([]byte, error) {
	review, _, err := readIntegrityPublication(directory, name, access, plan, evidence)
	if err != nil {
		return nil, err
	}
	return v5.EncodeIntegrityReview(review.IntegrityReview)
}

// ReviewScan connects one in-process monitor result to an independently
// selected event in a signed publication. Leave Evidence.Files nil. Only
// the acknowledged scan supplies the private rows. The caller needs the
// same disclosure authority and read lease as ReviewPublishedIntegrity.
func (p IntegrityPublication) ReviewScan(access IntegrityAccess, scan integrity.Observation) ([]byte, error) {
	event, err := scan.ComparisonReference()
	if err != nil || event != p.Plan.Event || scan.Head != p.Evidence.Approval.Expected || p.Evidence.Files != nil {
		return nil, ErrIntegrityRead
	}
	p.Evidence.Files = scan.PrivateFiles()
	replay, _, err := readIntegrityPublication(p.Directory, p.Name, access, p.Plan, p.Evidence)
	if err != nil || replay.end != scan.Cursor {
		return nil, ErrIntegrityRead
	}
	return v5.EncodeIntegrityReview(replay.IntegrityReview)
}

// A capsule and a private review use the same validated projection and the
// same publication. Never reopen the journal to obtain a separate receipt.
func readIntegrityPublication(directory *os.File, name string, access IntegrityAccess, plan IntegrityPlan, evidence IntegrityEvidence) (*integrityReplay, string, error) {
	if !access.Authorized || access.Now.UTC().Year() < 1970 || access.ValidUntil.UTC().Year() > 9999 || !access.Now.Before(access.ValidUntil) ||
		access.ValidUntil.Sub(access.Now) > v5.MaxSnapshotLifetime || !validDigest(access.SelectionSHA256) {
		return nil, "", ErrIntegrityRead
	}
	selection, err := plan.SelectionSHA256()
	if err != nil || selection != access.SelectionSHA256 {
		return nil, "", ErrIntegrityRead
	}
	in := plan.input()
	in.Claims, in.Records = evidence.Claims, evidence.Records
	if err := in.checkLimits(); err != nil {
		return nil, "", err
	}
	key := plan.Trust.Source.Authority.PublicKey
	if evidence.Approval.Expected.RecordSHA256 != plan.BaselineSHA256 ||
		evidence.Approval.Authority.Scope.Identity != in.Identity ||
		bytes.Equal(key, evidence.Approval.Authority.PublicKey) ||
		(evidence.Package != nil && bytes.Equal(key, evidence.Package.Authority.PublicKey)) {
		return nil, "", ErrIntegrityRead
	}
	window, receipt, err := journal.ReadBoundWindow(directory, name, plan.Trust)
	if err != nil {
		return nil, "", ErrIntegrityRead
	}
	in.Segment.Data, in.Segment.Checkpoint, in.Segment.Signature = window.Data, window.Checkpoint, window.Signature
	review, err := in.integrityFrame(plan.Event, selection, evidence)
	if err != nil {
		return nil, "", err
	}
	review.window = window
	return review, receipt, nil
}

// Only a separately authorized history may disclose the signals since the
// preceding native comparison. Ordinary reviews retain whole-window totals.
type integrityReplay struct {
	v5.IntegrityReview
	window        journal.PublishedWindow // Authenticated publication for optional scan audits.
	end           v5.JournalCursor        // End of the selected comparison, even inside a longer window.
	previous      uint64
	between       IntegritySignals
	timeline      IntegritySignalTimeline
	before, after IntegritySignals
}

func (in Input) integrityFrame(event v5.IncidentRecordReference, selection string, evidence IntegrityEvidence) (*integrityReplay, error) {
	expected, missing, err := in.plan()
	if err != nil {
		return nil, err
	}
	entries, err := readSegment(in.Segment, in.Identity)
	if err != nil {
		return nil, err
	}
	view, err := in.project(entries, expected, missing)
	if err != nil {
		return nil, err
	}
	if len(view.Incidents) != 1 {
		return nil, ErrUnboundClaim
	}
	group := view.Incidents[0]
	review := v5.IntegrityReview{
		IncidentSHA256:  reviewDigest("incident", in.Identity.ClusterID, in.Identity.NodeID, in.Identity.Epoch, group.ID),
		SelectionSHA256: selection, MissingClaims: len(group.Missing), MissingSources: len(view.MissingNativeSources),
	}
	if !summarizeLinks(&review, group.Links, event) {
		return nil, ErrUnboundClaim
	}
	var replay integrityReplay
	var interval, after v5.IntegrityReview
	var selected *journalEntry
	var cursor v5.JournalCursor
	for i := range entries {
		e := &entries[i]
		if e.Ref != event && (e.Format != "native" || e.SourceID.Value != "syswarden.integrity") {
			continue
		}
		// Native integrity event IDs bind the pre-append cursor. An exact
		// duplicate cannot also be authentic at a different position.
		if e.repeated {
			return nil, ErrIntegrityRead
		}
		seq, err := strconv.ParseUint(e.Sequence, 10, 64)
		if err != nil {
			return nil, ErrIntegrityRead
		}
		at := in.Segment.Context.Anchor.Cursor
		at.NextSequence, at.PreviousSHA256 = seq, e.previousSHA256
		if e.Ref == event {
			replay.before = integritySignals(review)
			selected, cursor = e, at
			continue
		}
		code, err := integrity.VerifyCoverageSignal(at, e.payload)
		if err != nil {
			return nil, ErrIntegrityRead
		}
		countSignal(&review, code)
		if selected != nil {
			countSignal(&after, code)
			continue
		}
		if e.Code.Value == "fim_match" || e.Code.Value == "fim_drift" {
			replay.previous = seq
			interval = v5.IntegrityReview{}
			replay.timeline = IntegritySignalTimeline{}
			continue
		}
		if code != "" && replay.previous != 0 {
			countSignal(&interval, code)
			// VerifyCoverageSignal checked the complete native event at
			// this cursor. Keep checking and counting beyond the limit.
			replay.timeline.record(IntegritySignal{
				Sequence: seq, Code: code, ReferencesBaseline: e.evidenceRef == evidence.Approval.Expected.RecordSHA256,
			})
		}
	}
	if selected == nil {
		return nil, ErrUnboundClaim
	}
	comparison, err := integrity.VerifyComparison(evidence.Approval, evidence.Files, cursor, selected.payload, evidence.Package)
	if err != nil {
		return nil, err
	}
	replay.end = cursor
	replay.end.NextSequence++
	replay.end.PreviousSHA256 = selected.frameSHA256
	review.Sequence, review.Manager = cursor.NextSequence, comparison.Manager
	review.Files, review.Changed = len(evidence.Files), len(comparison.Changes)
	for _, c := range comparison.Changes {
		if c.Missing {
			review.Missing++
		}
		if c.Replaced {
			review.Replaced++
		}
		if c.Content {
			review.Content++
		}
		if c.Metadata {
			review.Metadata++
		}
	}
	replay.after = integritySignals(after)
	replay.IntegrityReview, replay.between = review, integritySignals(interval)
	return &replay, nil
}

// A claim must explicitly name the selected comparison. Report all declared
// assessments for this incident, even if an endpoint or descriptor is missing.
func summarizeLinks(r *v5.IntegrityReview, links []Link, event v5.IncidentRecordReference) bool {
	linked := false
	for _, link := range links {
		claim, b := link.Relation, link.Binding
		if (claim.From == event && b.FromResolved) || (claim.To == event && b.ToResolved) {
			linked = true
		}
		if !b.FromResolved || !b.ToResolved || !b.EvidenceResolved || b.ContentState != v5.Present {
			r.Unresolved++
		}
		if claim.Kind == "causal_hypothesis" {
			r.Hypotheses++
		}
		switch claim.Support.State {
		case v5.Present:
		case v5.Stale:
			r.StaleClaims++
		case v5.Partial:
			r.PartialClaims++
		default:
			r.Unknown++
			continue
		}
		switch claim.Support.Value {
		case "supporting":
			r.Supporting++
		case "contradicting":
			r.Contradicting++
		case "inconclusive":
			r.Inconclusive++
		default:
			r.Unknown++
		}
	}
	return linked
}

// A later completed comparison cannot erase earlier gaps. These are counts
// of reported signals across the window, not durations or causal claims.
func countSignal(r *v5.IntegrityReview, code string) {
	switch code {
	case "fim_stale":
		r.Stale++
	case "fim_overflow":
		r.Overflow++
	case "fim_invalidated":
		r.Invalidated++
	case "fim_scan_only":
		r.ScanOnly++
	case "fim_incomplete":
		r.Incomplete++
	}
}

// VerifyIntegrityReview reproduces the complete frame from separately
// authorized inputs. No field in the supplied export selects its evidence.
func VerifyIntegrityReview(raw []byte, directory *os.File, name string, access IntegrityAccess, plan IntegrityPlan, evidence IntegrityEvidence) error {
	if len(raw) == 0 || len(raw) > v5.MaxIntegrityReviewBytes {
		return ErrIntegrityRead
	}
	expected, err := ReviewPublishedIntegrity(directory, name, access, plan, evidence)
	if err != nil || !bytes.Equal(raw, expected) {
		return ErrIntegrityRead
	}
	return nil
}
