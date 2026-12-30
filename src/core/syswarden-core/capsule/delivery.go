package capsule

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const (
	integrityVerifierSchema   = "syswarden.integrity-verifier.v1"
	maxIntegrityVerifierBytes = 8192
)

type integrityVerifierInput struct {
	Schema   string              `json:"schema"`
	Expected IntegrityCommitment `json:"expected"`
	Trust    Trust               `json:"trust"`
}

// IntegrityDeliveryGrant is private authority for one recipient and both
// exact transfers. The resolver authenticates the recipient, checks current
// permissions and supplies independently enrolled pins and trusted time.
// Neither the proof sender nor a digest alongside received bytes can grant access.
type IntegrityDeliveryGrant struct {
	RecipientSHA256 string    `json:"-"`
	VerifierSHA256  string    `json:"-"`
	ProofSHA256     string    `json:"-"`
	Now             time.Time `json:"-"`
}

func deliveryDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// VerifyIntegrityDelivery checks the private verifier input and redacted
// proof under a separate recipient grant before and after offline review.
// Keep both buffers under exclusive custody. No identifier, raw commitment
// or authority diagnostic is returned. Authenticity implies no completeness.
func VerifyIntegrityDelivery(proof, input []byte, resolve func() (IntegrityDeliveryGrant, error)) (IntegrityReport, error) {
	return verifyDelivery(proof, input, resolve, nil)
}

// IntegrityDeliveryReview records a successful private verification before
// release. It cannot establish that the recipient received a report. The
// fresh attempt identifier prevents reuse of an earlier acknowledgement.
type IntegrityDeliveryReview struct {
	Attempt         string    `json:"-"`
	RecipientSHA256 string    `json:"-"`
	VerifierSHA256  string    `json:"-"`
	ProofSHA256     string    `json:"-"`
	CheckedAt       time.Time `json:"-"`
}

// VerifyAuditedIntegrityDelivery requires an independently protected
// recorder to commit and acknowledge this exact review before releasing
// the report. The recorder must reject duplicate attempts and uncertain
// commits. A later grant failure leaves the review in private custody.
func VerifyAuditedIntegrityDelivery(proof, input []byte, resolve func() (IntegrityDeliveryGrant, error),
	record func(IntegrityDeliveryReview) (IntegrityDeliveryReview, error)) (IntegrityReport, error) {
	if record == nil {
		return IntegrityReport{}, ErrCapsule
	}
	return verifyDelivery(proof, input, resolve, record)
}

func verifyDelivery(proof, input []byte, resolve func() (IntegrityDeliveryGrant, error),
	record func(IntegrityDeliveryReview) (IntegrityDeliveryReview, error)) (IntegrityReport, error) {
	if resolve == nil || len(proof) == 0 || len(proof) > MaxBytes || len(input) == 0 || len(input) > maxIntegrityVerifierBytes {
		return IntegrityReport{}, ErrCapsule
	}
	proofPin, inputPin := deliveryDigest(proof), deliveryDigest(input)
	current := func() (IntegrityDeliveryGrant, bool) {
		g, err := resolve()
		return g, err == nil && validDigest(g.RecipientSHA256) && g.VerifierSHA256 == inputPin && g.ProofSHA256 == proofPin &&
			deliveryDigest(proof) == proofPin && deliveryDigest(input) == inputPin
	}
	first, ok := current()
	if !ok {
		return IntegrityReport{}, ErrCapsule
	}
	var in integrityVerifierInput
	if json.Unmarshal(input, &in) != nil || in.Schema != integrityVerifierSchema {
		return IntegrityReport{}, ErrCapsule
	}
	canonical, err := json.Marshal(in)
	defer clear(canonical)
	if err != nil || !bytes.Equal(input, canonical) {
		return IntegrityReport{}, ErrCapsule
	}
	report, err := VerifyIntegrity(proof, in.Expected, in.Trust, first.Now.Unix())
	if err != nil {
		return IntegrityReport{}, ErrCapsule
	}
	s := in.Trust.Snapshot
	deadline := min(in.Expected.ValidUntil, s.NotAfter, s.FreshUntil)
	refresh := func(after time.Time) (time.Time, bool) {
		last, ok := current()
		now := last.Now.UTC()
		return now, ok && last.RecipientSHA256 == first.RecipientSHA256 &&
			!now.Before(after) && now.Unix() < deadline
	}
	checked, ok := refresh(first.Now.UTC())
	if !ok {
		return IntegrityReport{}, ErrCapsule
	}
	if record != nil {
		review := IntegrityDeliveryReview{
			Attempt: rand.Text(), RecipientSHA256: first.RecipientSHA256,
			VerifierSHA256: inputPin, ProofSHA256: proofPin, CheckedAt: checked,
		}
		ack, err := record(review)
		if err != nil || ack != review {
			return IntegrityReport{}, ErrCapsule
		}
		if _, ok := refresh(checked); !ok {
			return IntegrityReport{}, ErrCapsule
		}
	}
	return report, nil
}
