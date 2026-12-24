//go:build linux && amd64

package response

import (
	"os"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
	"syswarden-core/journal"
)

// OutcomeExportGrant is a separate, current disclosure decision. Resolve
// the authenticated recipient, scope, revision and all pins from protected
// records. No ordinary read grant or historical approval permits transfer.
type OutcomeExportGrant struct {
	OutcomePins                     `json:"-"`
	Checkpoint                      v5.JournalCheckpointAnchor `json:"-"`
	RecipientSHA256, SnapshotSHA256 string                     `json:"-"`
	Disclosure                      Disclosure                 `json:"-"`
	Revision                        uint64                     `json:"-"`
	ValidFrom, ValidUntil           int64                      `json:"-"`
	Enabled, Revoked                bool                       `json:"-"`
}

func (g OutcomeExportGrant) permits(at int64, recipient, snapshot string, checkpoint v5.JournalCheckpointAnchor) bool {
	return g.Enabled && !g.Revoked && g.Revision != 0 && g.Disclosure == RedactedOnly &&
		g.ValidFrom > 0 && g.ValidFrom <= at && at < g.ValidUntil && g.ValidUntil <= maxPlanTime &&
		g.RecipientSHA256 == recipient && g.SnapshotSHA256 == snapshot && g.Checkpoint == checkpoint
}

// ExportOutcome releases only a copy of the exact signed redacted capsule
// for a verified application or confirmed rollback. Authenticate the intended
// recipient independently and authorize all private reads before entry.
// Hold the caller's exclusive lease through delivery and audit. The caller
// must discard the result on a custody, grant or recipient change.
func (v OfflineReview) ExportOutcome(directory, candidate *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, recipientSHA256 string, current func() (OutcomeExportGrant, time.Time, error)) ([]byte, error) {
	if current == nil || !nonzeroPin(recipientSHA256) || !nonzeroPin(v.Trust.SnapshotSHA256) {
		return nil, ErrProjection
	}
	raw, stamp, ok := readReceived(candidate)
	if !ok || fingerprint(raw) != v.CapsuleSHA256 {
		return nil, ErrProjection
	}
	var first OutcomeExportGrant
	lookups := 0
	report, err := v.VerifyReceivedOutcome(directory, candidate, basis.WithCustody(source), files, func() (OutcomePins, time.Time, error) {
		grant, now, err := current()
		if err != nil || !grant.permits(now.Unix(), recipientSHA256, v.Trust.SnapshotSHA256, basis.Trust.ExpectedNext) {
			return OutcomePins{}, time.Time{}, ErrProjection
		}
		lookups++
		if lookups == 1 {
			first = grant
		} else if grant != first || source.CheckHead(basis.Trust) != nil {
			// A new commit or pending recovery during the final grant
			// lookup must withhold even a still-valid historical capsule.
			return OutcomePins{}, time.Time{}, ErrProjection
		}
		return grant.OutcomePins, now, nil
	})
	if err != nil || lookups != 2 || !report.Evidence.Authentic || report.Evidence.Complete ||
		report.Evidence.Observation != capsule.Redacted || !sameReceived(candidate, raw, stamp) {
		return nil, ErrProjection
	}
	return raw, nil
}
