package response

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"reflect"
	"time"

	"syswarden-core/capsule"
	"syswarden-core/peerread"
)

// Disclosure selects the one authorized capsule representation. Neither
// choice permits disclosing observation digests in the terminal projection.
type Disclosure string

const (
	RedactedOnly    Disclosure = "redacted"
	WithCommitments Disclosure = "commitments"
)

// ReviewAccess comes from the current viewer authority and protected pins.
// FrameRevision identifies a view update. PeerRevision identifies the grant
// for the full selection, which can span multiple view updates.
type ReviewAccess struct {
	ScopeSHA256                               string
	FrameRevision, PeerRevision               uint64
	ValidFrom, ValidUntil                     int64
	ApprovalSHA256, HeadSHA256, CapsuleSHA256 string
	Disclosure                                Disclosure
}

type responseProof struct {
	Schema, Scope                                                  string
	Revision                                                       uint64
	At, Until                                                      int64
	Cluster, Node, Epoch, Incident, Action, Attempt, Head, History string
	Kind, Observation, Rollback                                    string
	ApprovalUntil, EffectUntil                                     int64
	Complete                                                       bool
}

func (a ReviewAccess) permits(at int64) bool {
	return a.ValidFrom > 0 && a.ValidFrom <= at && at < a.ValidUntil && a.ValidUntil <= maxPlanTime &&
		a.FrameRevision != 0 && a.PeerRevision != 0 && nonzeroPin(a.ScopeSHA256) &&
		nonzeroPin(a.ApprovalSHA256) && nonzeroPin(a.HeadSHA256) && nonzeroPin(a.CapsuleSHA256) &&
		(a.Disclosure == RedactedOnly || a.Disclosure == WithCommitments)
}

// Ordinary and incident reviews share the same borrowed response inputs.
// Bound each copy before allocating. A peer resolver may reuse the caller's
// buffers during either authorization check.
func freezeRequest(q Request) (Request, bool) {
	if len(q.Document) == 0 || len(q.Document) > MaxPlanBytes ||
		len(q.PlanSignature) != ed25519.SignatureSize || len(q.ApprovalSignature) != ed25519.SignatureSize ||
		len(q.Trust.PublicKey) != ed25519.PublicKeySize || len(q.Grant.PublicKey) != ed25519.PublicKeySize {
		return Request{}, false
	}
	q.Document = bytes.Clone(q.Document)
	q.PlanSignature = bytes.Clone(q.PlanSignature)
	q.ApprovalSignature = bytes.Clone(q.ApprovalSignature)
	q.Trust.PublicKey = bytes.Clone(q.Trust.PublicKey)
	q.Grant.PublicKey = bytes.Clone(q.Grant.PublicKey)
	return q, true
}

func freezeCapsule(trust capsule.Trust, raw []byte) (capsule.Trust, []byte, bool) {
	if len(raw) == 0 || len(raw) > capsule.MaxBytes ||
		len(trust.Root) != ed25519.PublicKeySize || len(trust.Signature) != ed25519.SignatureSize ||
		len(trust.Snapshot.Signer) != ed25519.PublicKeySize {
		return capsule.Trust{}, nil, false
	}
	trust.Root = bytes.Clone(trust.Root)
	trust.Snapshot.Signer = bytes.Clone(trust.Snapshot.Signer)
	trust.Signature = bytes.Clone(trust.Signature)
	return trust, bytes.Clone(raw), true
}

// ReviewEvidence produces only historical status for one authorized selection.
// Resolve the viewer, request, evidence trust and all pins independently under
// one review lease. Supply the original inspection. Protect output and deliver
// a separate digest pin. A match never authorizes an append or a host change.
func ReviewEvidence(directory *os.File, reader *peerread.Reader, selection Selection, access ReviewAccess, request Request, trust capsule.Trust, raw []byte) ([]byte, error) {
	q, ok := freezeRequest(request)
	if !ok {
		return nil, ErrProjection
	}
	keys, data, ok := freezeCapsule(trust, raw)
	if !ok {
		return nil, ErrProjection
	}
	history := watchHistory(directory, q.Trust.Expected)
	if history == nil {
		return nil, ErrProjection
	}
	sameInputs := func() bool {
		return bytes.Equal(raw, data) && reflect.DeepEqual(request, q) && reflect.DeepEqual(trust, keys) && history()
	}
	p, err := reviewProof(directory, reader, selection, access, q, keys, data, reviewChecks{sameInputs: sameInputs})
	if err != nil {
		return nil, ErrProjection
	}
	return json.Marshal(p)
}

// All checks run inside the same pair of peer authorization checks. Only
// incident recovery may inspect an append beyond the protected head.
type reviewChecks struct {
	sameInputs func() bool
	probe      *appendProbe
	successor  *signedSuccessor
	replay     func(Receipt) bool
	status     func(Receipt, int64) bool
}

type signedSuccessor struct {
	head string
	raw  []byte
}

func reviewProof(directory *os.File, reader *peerread.Reader, selection Selection, access ReviewAccess, request Request, trust capsule.Trust, raw []byte, checks reviewChecks) (responseProof, error) {
	if reader == nil || checks.sameInputs == nil || len(raw) == 0 || len(raw) > capsule.MaxBytes {
		return responseProof{}, ErrProjection
	}
	window := func() (time.Time, time.Time, error) {
		return reader.ReviewWindow(selection.Peer, access.ScopeSHA256, access.PeerRevision)
	}
	start, _, err := window()
	if err != nil || !checks.sameInputs() || !access.permits(start.Unix()) || fingerprint(raw) != access.CapsuleSHA256 {
		return responseProof{}, ErrProjection
	}
	entry, ok := selection.Peer.Entry()
	// After a restart a disputed append or independently inspected status
	// can use the protected head. A supplied receipt must still match in full.
	checkReceipt := checks.probe == nil && checks.status == nil || selection.History != (Receipt{})
	if !ok || entry.Identity != request.Trust.Expected.Identity || checkReceipt && selection.History.Head() != access.HeadSHA256 {
		return responseProof{}, ErrProjection
	}
	receipt, err := recoverReviewed(directory, request, access.ApprovalSHA256, access.HeadSHA256, start.Unix(), checks.probe)
	// Normalize only the append restriction on this local copy. Every stored
	// field, including the observations, must match the independent replay.
	selection.History.reviewOnly = true
	if err != nil || checkReceipt && receipt != selection.History {
		return responseProof{}, ErrProjection
	}
	report, err := verifyReview(receipt, request, trust, raw, access.Disclosure, start.Unix())
	// A diagnostic must observe the same chronology as a signed successor,
	// even when the proposed observation has not reached the local file.
	if err != nil || checks.probe != nil && checks.probe.proposed.At < report.SignedAt {
		return responseProof{}, ErrProjection
	}
	if checks.status != nil && !checks.status(receipt, start.Unix()) {
		return responseProof{}, ErrProjection
	}
	if next := checks.successor; next != nil {
		if access.Disclosure != RedactedOnly {
			return responseProof{}, ErrProjection
		}
		receipt, report, err = next.verify(receipt, report, checks.probe, request, trust, start.Unix())
		if err != nil {
			return responseProof{}, ErrProjection
		}
	}
	if checks.replay != nil && !checks.replay(receipt) {
		return responseProof{}, ErrProjection
	}
	// Disk and signature checks may outlive the reader's original grant.
	end, limit, err := window()
	until := min(access.ValidUntil, limit.Unix(), trust.Snapshot.NotAfter, trust.Snapshot.FreshUntil)
	// Check after both peer lookups. A change at the first lookup must
	// stop the review before a later callback can restore the old bytes.
	if err != nil || !checks.sameInputs() || end.Before(start) || end.Unix() >= until || fingerprint(raw) != access.CapsuleSHA256 {
		return responseProof{}, ErrProjection
	}
	return projectProof(access, receipt, report, end.Unix(), until), nil
}

// Reconstruct the successor from the exact observation matched under
// the log lock. A second read could observe a different suffix. Both
// the offline recipient and the private display require this ordering.
func (next signedSuccessor) verify(prior Receipt, before capsule.Report, probe *appendProbe, request Request, trust capsule.Trust, at int64) (Receipt, capsule.Report, error) {
	if probe == nil || probe.state != ProposedPresent || probe.proposed.At < before.SignedAt {
		return Receipt{}, capsule.Report{}, ErrProjection
	}
	receipt, _, err := advance(prior, probe.proposed)
	if err != nil || receipt.Head() != next.head {
		return Receipt{}, capsule.Report{}, ErrProjection
	}
	report, err := verifyReview(receipt, request, trust, next.raw, RedactedOnly, at)
	if err != nil || report.Complete {
		return Receipt{}, capsule.Report{}, ErrProjection
	}
	return receipt, report, nil
}

func verifyReview(r Receipt, q Request, trust capsule.Trust, raw []byte, disclosure Disclosure, at int64) (capsule.Report, error) {
	for _, key := range [][]byte{trust.Root, trust.Snapshot.Signer} {
		if bytes.Equal(key, q.Trust.PublicKey) || bytes.Equal(key, q.Grant.PublicKey) {
			return capsule.Report{}, ErrProjection
		}
	}
	expected, err := r.Evidence(disclosure == RedactedOnly)
	if err != nil {
		return capsule.Report{}, err
	}
	report, err := capsule.Verify(raw, expected, trust, at)
	if err != nil || !report.Authentic || report.SignedAt < r.at {
		return capsule.Report{}, ErrProjection
	}
	return report, nil
}

func projectProof(a ReviewAccess, r Receipt, report capsule.Report, at, until int64) responseProof {
	names := map[capsule.Status]string{
		capsule.Present: "present", capsule.Missing: "missing", capsule.Redacted: "redacted", capsule.NotApplicable: "not_applicable",
	}
	p := r.plan
	return responseProof{
		Schema: "syswarden.response-review.v1", Scope: a.ScopeSHA256, Revision: a.FrameRevision, At: at, Until: until,
		Cluster: p.Identity.ClusterID, Node: p.Identity.NodeID, Epoch: p.Identity.Epoch,
		Incident: p.IncidentID, Action: p.ActionID, Attempt: p.AttemptID, Head: r.head, History: r.State(),
		Kind: p.Kind, Observation: names[report.Observation], Rollback: names[report.RollbackResult],
		ApprovalUntil: r.deadline, EffectUntil: p.EffectExpiresAt, Complete: report.Complete,
	}
}
