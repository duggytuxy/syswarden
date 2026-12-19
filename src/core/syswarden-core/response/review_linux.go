package response

import (
	"bytes"
	"encoding/json"
	"os"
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

// ReviewEvidence produces only historical status for one authorized selection.
// Resolve the viewer, request, evidence trust and all pins independently under
// one review lease. Supply the original inspection. Protect output and deliver
// a separate digest pin. A match never authorizes an append or a host change.
func ReviewEvidence(directory *os.File, reader *peerread.Reader, selection Selection, access ReviewAccess, request Request, trust capsule.Trust, raw []byte) ([]byte, error) {
	p, err := reviewProof(directory, reader, selection, access, request, trust, raw, reviewChecks{})
	if err != nil {
		return nil, err
	}
	return json.Marshal(p)
}

// Both checks run inside the same pair of peer authorization checks. Only
// incident recovery may inspect an append beyond the protected head.
type reviewChecks struct {
	probe  *appendProbe
	replay func(Receipt) bool
}

func reviewProof(directory *os.File, reader *peerread.Reader, selection Selection, access ReviewAccess, request Request, trust capsule.Trust, raw []byte, checks reviewChecks) (responseProof, error) {
	if reader == nil || len(raw) == 0 || len(raw) > capsule.MaxBytes {
		return responseProof{}, ErrProjection
	}
	window := func() (time.Time, time.Time, error) {
		return reader.ReviewWindow(selection.Peer, access.ScopeSHA256, access.PeerRevision)
	}
	start, _, err := window()
	if err != nil || !access.permits(start.Unix()) || fingerprint(raw) != access.CapsuleSHA256 {
		return responseProof{}, ErrProjection
	}
	entry, ok := selection.Peer.Entry()
	// After a restart a diagnostic can reconstruct the prefix from the
	// independently pinned head. A supplied receipt must still match in full.
	checkReceipt := checks.probe == nil || selection.History != (Receipt{})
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
	if err != nil || checks.replay != nil && !checks.replay(receipt) {
		return responseProof{}, ErrProjection
	}
	// Disk and signature checks may outlive the reader's original grant.
	end, limit, err := window()
	until := min(access.ValidUntil, limit.Unix(), trust.Snapshot.NotAfter, trust.Snapshot.FreshUntil)
	// A callback may reuse the buffer while revalidating the selection.
	// Refuse any change to the independently pinned capsule before release.
	if err != nil || end.Before(start) || end.Unix() >= until || fingerprint(raw) != access.CapsuleSHA256 {
		return responseProof{}, ErrProjection
	}
	return projectProof(access, receipt, report, end.Unix(), until), nil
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
