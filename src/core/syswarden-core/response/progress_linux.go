package response

import (
	"bytes"
	"encoding/json"

	"syswarden-core/capsule"
)

// PriorCheckpoint holds the private log and redacted capsule retained before
// an interruption. Obtain both pins separately from the protected checkpoint.
// The caller must authorize both reads and keep all inputs immutable.
type PriorCheckpoint struct {
	History, Capsule          []byte `json:"-"`
	HeadSHA256, CapsuleSHA256 string `json:"-"`
}

// VerifyRedactedProgress checks that a later signed view strictly extends
// the last protected view of the same attempt. Both signatures must still
// verify under the same current trust snapshot. Only the new report leaves
// this check. It cannot authorize action, retry or checkpoint advancement.
func (v OfflineReview) VerifyRedactedProgress(prior PriorCheckpoint, history, raw []byte, now int64) (capsule.Report, error) {
	if len(history) > maxHistory || len(prior.History) == 0 || len(prior.History) >= len(history) ||
		len(raw) == 0 || len(raw) > capsule.MaxBytes || prior.HeadSHA256 == v.HeadSHA256 ||
		!bytes.HasPrefix(history, prior.History) {
		return capsule.Report{}, ErrProjection
	}

	earlier := v
	earlier.HeadSHA256, earlier.CapsuleSHA256 = prior.HeadSHA256, prior.CapsuleSHA256
	before, err := earlier.VerifyRedacted(prior.History, prior.Capsule, now)
	if err != nil {
		return capsule.Report{}, ErrProjection
	}
	after, err := v.VerifyRedacted(history, raw, now)
	if err != nil {
		return capsule.Report{}, ErrProjection
	}

	// Both complete logs have passed canonical replay, including the final
	// newline. Reject a backdated first append even when a later record and
	// its capsule would put the end of the history after the checkpoint.
	line, _, found := bytes.Cut(history[len(prior.History):], []byte{'\n'})
	var first Observation
	if !found || json.Unmarshal(line, &first) != nil || first.At < before.SignedAt {
		return capsule.Report{}, ErrProjection
	}
	return after, nil
}
