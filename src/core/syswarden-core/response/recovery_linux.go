package response

import "os"

// RecoverReviewed checks historical evidence only. Resolve the original
// inspection, both anchors and current signer and approver trust independently.
// Review after expiry is permitted. Revocation still prevents review.
func RecoverReviewed(directory *os.File, request Request, approvalHash, expectedHead string, now int64) (Receipt, error) {
	return recoverReviewed(directory, request, approvalHash, expectedHead, now, nil)
}

func recoverReviewed(directory *os.File, request Request, approvalHash, expectedHead string, now int64, probe *appendProbe) (Receipt, error) {
	if probe != nil && (probe.proposed.At > now || probe.proposed.Event == started) {
		return Receipt{}, ErrHistory
	}
	return reviewHistory(request, approvalHash, expectedHead, now, func(base Receipt) (Receipt, error) {
		return accessLog(directory, base, nil, probe)
	})
}

// Both local recovery and offline review require the same signed inputs,
// inspection time and exact protected head. Neither can issue a writer receipt.
func reviewHistory(request Request, approvalHash, expectedHead string, now int64, read func(Receipt) (Receipt, error)) (Receipt, error) {
	at := request.Inspection.ObservedAt
	if now <= 0 || now > maxPlanTime || at > now || !nonzeroPin(approvalHash) || !nonzeroPin(expectedHead) {
		return Receipt{}, ErrHistory
	}
	base, err := request.authorize(at)
	if err != nil {
		return Receipt{}, err
	}
	if base.approvalHash != approvalHash {
		return Receipt{}, ErrHistory
	}
	base.head = expectedHead
	r, err := read(base)
	if err != nil {
		return Receipt{}, err
	}
	if r.intentAt != at || r.deadline != base.deadline || r.at > now {
		return Receipt{}, ErrHistory
	}
	r.reviewOnly = true
	return r, nil
}

// AppendState describes the bytes observed under the directory lock. Neither
// state establishes an action outcome, durability or permission to retry.
type AppendState string

const (
	PreviousOnly    AppendState = "previous_only"
	ProposedPresent AppendState = "proposed_present"
)

type appendProbe struct {
	proposed Observation
	state    AppendState
}

// InspectAcknowledgement checks one independently retained proposed append
// against the preceding protected receipt. Missing, partial, conflicting or
// additional history requires separate reconciliation. No head is advanced.
func InspectAcknowledgement(directory *os.File, previous Receipt, proposed Observation, now int64) (AppendState, error) {
	if !nonzeroPin(previous.head) || proposed.Event == started || now <= 0 || now > maxPlanTime || proposed.At > now {
		return "", ErrHistory
	}
	probe := appendProbe{proposed: proposed}
	r, err := accessLog(directory, previous, nil, &probe)
	if err != nil {
		return "", err
	}
	// The review restriction belongs to the caller's receipt, not the log.
	r.reviewOnly = previous.reviewOnly
	if r != previous {
		return "", ErrHistory
	}
	return probe.state, nil
}
