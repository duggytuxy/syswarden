package capsule

import (
	"bytes"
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
	last, ok := current()
	s := in.Trust.Snapshot
	if !ok || last.RecipientSHA256 != first.RecipientSHA256 || last.Now.UTC().Before(first.Now.UTC()) ||
		last.Now.Unix() >= min(in.Expected.ValidUntil, s.NotAfter, s.FreshUntil) {
		return IntegrityReport{}, ErrCapsule
	}
	return report, nil
}
