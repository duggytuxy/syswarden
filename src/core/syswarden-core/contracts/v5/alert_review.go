package v5

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
)

const (
	AlertReviewSchema   = "syswarden.alert-review.v1"
	MaxAlertReviewBytes = 2048
	AlertReviewSeconds  = 90
)

var ErrAlertReview = errors.New("invalid historical alert review")

// AlertReview is a private projection of one independently selected evaluation.
// Digests identify the selected records even when the decision is missing.
// Nothing in this representation establishes execution or current protection.
type AlertReview struct {
	Scope                                                              string
	Revision                                                           uint64
	At, Until                                                          int64
	Identity                                                           NodeIdentity
	IncidentID, EventSHA256, DecisionSHA256                            string
	Sequence                                                           uint64
	ReceiptState, ClockQuality                                         string
	Layer, ObservedSeverity, Verdict, DecisionSeverity                 Field
	Bound, Degraded                                                    bool
	Evaluations, Unbound, MissingSources, MissingClaims, Contradicting int
}

type alertFrame struct {
	Schema, Scope                  string
	Revision                       uint64
	At, Until                      int64
	Cluster, Node, Epoch, Incident string
	Lines                          []string
}

func (r AlertReview) valid() bool {
	if r.Revision == 0 || r.At <= 0 || r.Until <= r.At || r.Until > 253402300799 ||
		r.Until-r.At > AlertReviewSeconds || r.Identity.Validate() != nil ||
		r.Sequence == 0 || r.Sequence == math.MaxUint64 || !strings.HasPrefix(r.IncidentID, "evaluation.") {
		return false
	}
	for _, s := range []string{r.Scope, strings.TrimPrefix(r.IncidentID, "evaluation."), r.EventSHA256, r.DecisionSHA256} {
		if !digest(s) || s == strings.Repeat("0", 64) {
			return false
		}
	}
	severity := member("informational", "low", "medium", "high", "critical")
	if !member(Present, Stale)(r.ReceiptState) || !member("unknown", "synchronized", "unsynchronized")(r.ClockQuality) ||
		!r.Layer.validate(member("L2", "L3", "L4", "L5", "L6", "L7")) ||
		!r.ObservedSeverity.validate(severity) || !r.DecisionSeverity.validate(severity) || !r.Verdict.validate(member("allow", "block", "observe")) {
		return false
	}
	if r.Evaluations < 1 || r.Evaluations > 256 || r.Unbound < 0 || r.Unbound > r.Evaluations ||
		r.MissingSources < 0 || r.MissingSources > 64 || r.MissingClaims < 0 || r.MissingClaims > 256-r.Evaluations ||
		r.Contradicting < 0 || r.Contradicting > 256-r.Evaluations-r.MissingClaims {
		return false
	}
	if !r.Degraded && (r.Unbound+r.MissingSources+r.MissingClaims+r.Contradicting > 0 || r.ClockQuality != "synchronized") {
		return false
	}
	if r.Bound {
		return r.Unbound < r.Evaluations
	}
	return r.Unbound > 0 && r.Verdict == r.DecisionSeverity && member(Missing, Unavailable)(r.Verdict.State)
}

func alertField(f Field) string {
	if f.State == Present {
		return f.Value
	}
	if f.Value == "" {
		return f.State
	}
	return f.State + "/" + f.Value
}

// EncodeAlertReview renders one common explanation for private text and
// terminal readers. The caller authenticates the bindings and exact output.
func EncodeAlertReview(r AlertReview) ([]byte, error) {
	if !r.valid() {
		return nil, ErrAlertReview
	}
	pair, quality := "unbound", "complete"
	if r.Bound {
		pair = "bound"
	}
	if r.Degraded {
		quality = "degraded"
	}
	lines := []string{
		"Incident: " + strings.TrimPrefix(r.IncidentID, "evaluation."),
		"Event: " + r.EventSHA256,
		"Decision: " + r.DecisionSHA256,
		fmt.Sprintf("Journal seq %d / receipt %s / clock %s", r.Sequence, r.ReceiptState, r.ClockQuality),
		fmt.Sprintf("Layer %s / observed severity %s", alertField(r.Layer), alertField(r.ObservedSeverity)),
		fmt.Sprintf("Intent %s / severity %s / inputs %s", alertField(r.Verdict), alertField(r.DecisionSeverity), pair),
		fmt.Sprintf("Evaluations %d / unbound %d / contradictions %d", r.Evaluations, r.Unbound, r.Contradicting),
		fmt.Sprintf("Missing sources %d / missing claims %d / window %s", r.MissingSources, r.MissingClaims, quality),
		"Enforcement: unverified",
	}
	for _, line := range lines {
		if len(line) > 80 {
			return nil, ErrAlertReview
		}
	}
	data, err := json.Marshal(alertFrame{Schema: AlertReviewSchema, Scope: r.Scope, Revision: r.Revision, At: r.At, Until: r.Until,
		Cluster: r.Identity.ClusterID, Node: r.Identity.NodeID, Epoch: r.Identity.Epoch, Incident: r.IncidentID, Lines: lines})
	if err != nil || len(data) > MaxAlertReviewBytes {
		return nil, ErrAlertReview
	}
	return data, nil
}
