//go:build linux && amd64

package response

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"reflect"
	"time"

	"syswarden-core/incident"
	"syswarden-core/journal"
)

// RestoreApproval is a separate human decision for one verified quarantine.
// Resolve the exact destination and its ownership under independent custody.
// Keep the signed bytes private. The original approval covers quarantine only.
type RestoreApproval struct {
	PlanSHA256, HeadSHA256, CapsuleSHA256 string
	ProcedureSHA256, DestinationSHA256    string
	ApproverID, ExecutorID                string
	Generation                            uint64
	ApprovedAt, MFAAt, ExpiresAt          int64
}

func (RestoreApproval) MarshalJSON() ([]byte, error) { return nil, ErrProjection }

// Message frames the canonical decision in a separate signing domain.
// Protect SHA-256(message || signature) independently for both lookups.
func (a RestoreApproval) Message() ([]byte, error) {
	if !validPlanHashes(a.PlanSHA256, a.HeadSHA256, a.CapsuleSHA256, a.ProcedureSHA256, a.DestinationSHA256) ||
		!validPlanIDs(a.ApproverID, a.ExecutorID) || a.ApproverID == a.ExecutorID || a.Generation == 0 ||
		!recent(a.ApprovedAt, a.MFAAt) || a.ExpiresAt <= a.ApprovedAt || a.ExpiresAt > maxPlanTime {
		return nil, ErrApproval
	}
	type body RestoreApproval
	data, err := json.Marshal(body(a))
	if err != nil {
		return nil, ErrApproval
	}
	msg := binary.BigEndian.AppendUint64([]byte("syswarden.response-restore-approval.v1\x00"), uint64(len(data)))
	sum := sha256.Sum256(data)
	return append(append(msg, data...), sum[:]...), nil
}

// RestoreInspection combines the independently retained historical pins
// with a new grant and observations under the exclusive operation lease.
// Resolve Plan again from the current incident, object and recovery copy.
type RestoreInspection struct {
	OutcomePins                         `json:"-"`
	Plan                                Plan   `json:"-"`
	Grant                               Grant  `json:"-"`
	RestoreApprovalSHA256, ExecutorID   string `json:"-"`
	ObservedAt, ExecutorMFAAt           int64  `json:"-"`
	StateSHA256, CurrentUnrelatedSHA256 string `json:"-"`
	DestinationSHA256                   string `json:"-"`
	AccessPreserved, DestinationFree    bool   `json:"-"`
}

func (c RestoreInspection) matches(p Plan, a RestoreApproval, digest string, now int64) bool {
	g := c.Grant
	return c.RestoreApprovalSHA256 == digest && g.Enabled && !g.Revoked &&
		g.Generation == a.Generation && g.ApproverID == a.ApproverID && g.ExecutorID == a.ExecutorID &&
		g.ValidFrom > 0 && g.ValidFrom <= a.ApprovedAt && now < g.ValidUntil && g.ValidUntil <= maxPlanTime &&
		recent(now, a.ApprovedAt) && now < a.ExpiresAt &&
		c.ExecutorID == a.ExecutorID && recent(now, c.ExecutorMFAAt) && c.ObservedAt == now &&
		c.Plan == p && c.StateSHA256 == p.AfterSHA256 && c.AccessPreserved &&
		c.CurrentUnrelatedSHA256 == c.UnrelatedSHA256 &&
		c.DestinationFree && c.DestinationSHA256 == a.DestinationSHA256
}

// RestoreReview records only the timing of a private comparison. It cannot
// authorize an effect, consume an approval or establish that a restore ran.
type RestoreReview struct {
	QuarantineVerifiedAt, ApprovedAt, ReviewedAt, ApprovalUntil int64 `json:"-"`
}

// ReviewQuarantineRestore compares two fresh inspections around the original
// incident and outcome replay. Authorize the private reads before entry and
// retain exclusive custody throughout. No receipt or new head is issued.
func (v OfflineReview) ReviewQuarantineRestore(directory, incoming *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, a RestoreApproval, signature []byte, current func() (RestoreInspection, time.Time, error)) (RestoreReview, error) {
	p := v.Request.Trust.Expected
	message, err := a.Message()
	if err != nil || current == nil || len(signature) != ed25519.SignatureSize || p.Kind != Quarantine || !p.separateSafeguards() ||
		a.PlanSHA256 != v.Request.Trust.PlanSHA256 || a.HeadSHA256 != v.HeadSHA256 || a.CapsuleSHA256 != v.CapsuleSHA256 ||
		a.ProcedureSHA256 != p.RollbackSHA256 || a.ApproverID == p.InitiatorID {
		return RestoreReview{}, ErrApproval
	}
	sig := bytes.Clone(signature)
	digest := fingerprint(append(message, sig...))
	var first RestoreInspection
	var lastKey ed25519.PublicKey
	lookups := 0
	unchanged := func() bool {
		return bytes.Equal(signature, sig) && bytes.Equal(lastKey, first.Grant.PublicKey)
	}
	bindings := inspectionBindings{approval: unchanged, restoreDestination: a.DestinationSHA256}
	report, err := v.verifyInspections(directory, incoming, basis.WithCustody(source), files, confirmedOutcome, bindings, func() (OutcomePins, time.Time, error) {
		check, now, err := current()
		if err != nil || !bytes.Equal(signature, sig) || !check.matches(p, a, digest, now.Unix()) {
			return OutcomePins{}, time.Time{}, ErrApproval
		}
		lookups++
		if lookups == 1 {
			key := check.Grant.PublicKey
			if !acceptedKey(key) || key.Equal(v.Request.Trust.PublicKey) || key.Equal(v.Trust.Root) ||
				key.Equal(v.Trust.Snapshot.Signer) || bytes.Equal(key, basis.Trust.Source.Authority.PublicKey) ||
				!ed25519.Verify(key, message, sig) {
				return OutcomePins{}, time.Time{}, ErrApproval
			}
			first = check
			first.Grant.PublicKey = bytes.Clone(key)
		} else {
			// Each inspection must be current at its own lookup. The enclosing
			// incident replay also checks subsecond rollback and expiry.
			if check.ObservedAt < first.ObservedAt {
				return OutcomePins{}, time.Time{}, ErrApproval
			}
			first.ObservedAt = check.ObservedAt
			if !reflect.DeepEqual(first, check) {
				return OutcomePins{}, time.Time{}, ErrApproval
			}
		}
		lastKey = check.Grant.PublicKey
		return check.OutcomePins, now, nil
	})
	if err != nil || lookups != 2 || report.History != string(Verified) || report.Kind != Quarantine ||
		report.Evidence.SignedAt > a.ApprovedAt || !unchanged() {
		return RestoreReview{}, ErrApproval
	}
	return RestoreReview{
		QuarantineVerifiedAt: report.Timeline[len(report.Timeline)-1].At,
		ApprovedAt:           a.ApprovedAt, ReviewedAt: first.ObservedAt,
		ApprovalUntil: min(a.ExpiresAt, first.Grant.ValidUntil, a.ApprovedAt+300),
	}, nil
}
