package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"

	"syswarden-core/capsule"
)

const (
	maxReviewBytes = 512
	reviewPinBytes = 2 * sha256.Size
)

// Require the original private projection and an independently retained
// SHA-256 pin. A matching digest alone cannot authenticate its source.
func pinnedReview(data, pin []byte) (privateReview, bool) {
	if len(data) == 0 || len(data) > maxReviewBytes || len(pin) != reviewPinBytes {
		return privateReview{}, false
	}
	sum := sha256.Sum256(data)
	var r privateReview
	if string(pin) != hex.EncodeToString(sum[:]) || json.Unmarshal(data, &r) != nil ||
		r.CheckedAt.Location() != time.UTC || len(r.Attempt) < 26 || len(r.Attempt) > 64 {
		return privateReview{}, false
	}
	// Match the recorder's crypto/rand.Text alphabet.
	for _, c := range r.Attempt {
		if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return privateReview{}, false
		}
	}
	canonical, err := json.Marshal(r)
	defer clear(canonical)
	return r, err == nil && bytes.Equal(canonical, data)
}

// A recorded check can survive a late refusal. Verify the signed statement
// again with current authority without issuing a delivery acknowledgement.
func verifyRetainedReview(proof, input, permit, data, pin []byte, resolve func() (capsule.IntegrityDeliveryGrant, error)) bool {
	r, ok := pinnedReview(data, pin)
	if !ok {
		return false
	}
	// Require the same permit to cover the recorded instant and both
	// current lookups. The protected permit binds the UID and recipient.
	original, err := capsule.ResolveIntegrityDeliveryPermit(permit, os.Geteuid(), r.CheckedAt)
	if err != nil || r.RecipientSHA256 != original.RecipientSHA256 ||
		r.VerifierSHA256 != original.VerifierSHA256 || r.ProofSHA256 != original.ProofSHA256 {
		return false
	}
	report, err := capsule.VerifyIntegrityDelivery(proof, input, func() (capsule.IntegrityDeliveryGrant, error) {
		current, err := resolve()
		if err != nil || current.Now.Before(r.CheckedAt) || current.RecipientSHA256 != original.RecipientSHA256 ||
			current.ProofSHA256 != original.ProofSHA256 || current.VerifierSHA256 != original.VerifierSHA256 {
			return capsule.IntegrityDeliveryGrant{}, capsule.ErrCapsule
		}
		return current, nil
	})
	// The signed grant and disclosure intervals already cover the entire
	// span from signing to the current checks. The review must lie inside it.
	return err == nil && report.Authentic && report.Redacted && report.SignedAt <= r.CheckedAt.Unix()
}
