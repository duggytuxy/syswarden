package response

import "syswarden-core/capsule"

// OfflineReview holds private verifier inputs provisioned independently
// of the capsule and history. Resolve current trust, the original signed
// request and inspection, all three pins and read permission separately.
// The signed plan commits to an incident. This check does not replay the
// incident journal or grant access to a peer view.
type OfflineReview struct {
	Request                                   Request       `json:"-"`
	Trust                                     capsule.Trust `json:"-"`
	ApprovalSHA256, HeadSHA256, CapsuleSHA256 string        `json:"-"`
}

// VerifyRedacted checks the exact canonical attempt log and a redacted
// capsule without file, network or key store access. Keep the bounded inputs
// immutable through the call. Only the capsule may cross the export boundary.
func (v OfflineReview) VerifyRedacted(history, raw []byte, now int64) (capsule.Report, error) {
	if len(history) == 0 || len(history) > maxHistory || len(raw) == 0 || len(raw) > capsule.MaxBytes ||
		!nonzeroPin(v.CapsuleSHA256) || fingerprint(raw) != v.CapsuleSHA256 {
		return capsule.Report{}, ErrProjection
	}
	r, err := reviewHistory(v.Request, v.ApprovalSHA256, v.HeadSHA256, now, func(base Receipt) (Receipt, error) {
		return replay(base, history, nil)
	})
	if err != nil {
		return capsule.Report{}, ErrProjection
	}
	report, err := verifyReview(r, v.Request, v.Trust, raw, RedactedOnly, now)
	if err != nil || report.Complete {
		return capsule.Report{}, ErrProjection
	}
	return report, nil
}
