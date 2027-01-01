package incident

import (
	"encoding/hex"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// BlockReplay selects one historical explanation independently of the
// current block records. Obtain both digests and the evaluation from the
// authorized replay plan, never from a browser or the candidate publication.
type BlockReplay struct {
	Selected                      EvaluationPin `json:"-"`
	BasisSHA256, CheckpointSHA256 string        `json:"-"`
}

// Matches checks the exact event, decision and policy before any private
// lookup. Record identifiers and digests are checked again during replay.
func (p BlockReplay) Matches(s v5.BlockSelection) bool {
	e := p.Selected
	return s.Validate() == nil && validDigest(p.BasisSHA256) && validDigest(p.CheckpointSHA256) &&
		validPin(e.Event, v5.EventSchema) && validPin(e.Decision, v5.PolicyDecisionSchema) &&
		e.Event.SHA256 == hex.EncodeToString(s.Pins.Event[:]) && e.Decision.SHA256 == hex.EncodeToString(s.Pins.Decision[:]) &&
		e.PolicyRef == s.PolicyRef && e.PolicySHA256 == s.PolicySHA256
}

// BlockIncident keeps the stable identity private. MissingSources and
// Degraded describe the entire replay window. The other counts belong to
// this incident only. None of the counts measures enforcement.
type BlockIncident struct {
	IncidentID                                                         string `json:"-"`
	Evaluations, Unbound, MissingClaims, Contradicting, MissingSources int    `json:"-"`
	Degraded, SourceMissing, ObservationMissing, ClockUncertain        bool   `json:"-"`
}

// ReviewBlock joins an authenticated journal evaluation to four independent
// block records. The verifier's reading is separate from the historical
// decision. No causal link to the current control follows from this join.
// The caller retains the basis and authorizes private access as for Replay.
func (b ResponseBasis) ReviewBlock(p BlockReplay, s v5.BlockSelection, records v5.BlockRecords, at time.Time) (BlockIncident, error) {
	if !p.Matches(s) || b.Selected != p.Selected || b.Trust.Source.Anchor.Cursor.Identity != s.Attempt.ExpectedIdentity ||
		b.Trust.ExpectedNext.PreviousSHA256 != p.CheckpointSHA256 || p.Selected.Event.RecordID != records.Event.EventID.Value ||
		p.Selected.Decision.RecordID != records.Decision.DecisionID {
		return BlockIncident{}, ErrInvalidPlan
	}
	review, err := v5.ReviewBlock(records, s, at)
	if err != nil || review.Current == "unverified" {
		return BlockIncident{}, ErrUnboundClaim
	}
	same := b.WatchPublication()
	if same == nil {
		return BlockIncident{}, errReplaySegment
	}
	// Check even the unselected records at the start of the read. A later
	// assessment cannot bring a future claim into the original explanation.
	x, digest, err := b.replay(at,
		v5.IncidentRecordReference{Schema: v5.ActionOutcomeSchema, RecordID: records.Outcome.OutcomeID, SHA256: hex.EncodeToString(s.Pins.Outcome[:])},
		v5.IncidentRecordReference{Schema: v5.ControlSnapshotSchema, RecordID: records.Control.SnapshotID, SHA256: hex.EncodeToString(s.Pins.Control[:])})
	if err != nil {
		return BlockIncident{}, err
	}
	if digest != p.BasisSHA256 || x.CheckpointSHA256 != p.CheckpointSHA256 || !same() {
		return BlockIncident{}, ErrUnboundClaim
	}
	return BlockIncident{IncidentID: x.IncidentID, Evaluations: x.Evaluations, Unbound: x.Unbound,
		MissingClaims: x.MissingClaims, Contradicting: x.Contradicting, MissingSources: x.MissingSources,
		Degraded: x.Degraded, SourceMissing: x.Observation.SourceID.State != v5.Present,
		ObservationMissing: x.Observation.ObservedAt.State != v5.Present, ClockUncertain: x.Observation.ClockQuality != "synchronized"}, nil
}
