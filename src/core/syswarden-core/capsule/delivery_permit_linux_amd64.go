package capsule

import (
	"bytes"
	"encoding/json"
	"math"
	"time"

	v5 "syswarden-core/contracts/v5"
)

const (
	integrityPermitSchema   = "syswarden.integrity-delivery.v1"
	MaxIntegrityPermitBytes = 512
)

// This private record is trusted only through independent provisioning.
// The sender of either transfer cannot issue it.
type deliveryPermit struct {
	Schema          string `json:"schema"`
	UID             int    `json:"uid"`
	RecipientSHA256 string `json:"recipient_sha256"`
	VerifierSHA256  string `json:"verifier_sha256"`
	ProofSHA256     string `json:"proof_sha256"`
	From            int64  `json:"from"`
	Until           int64  `json:"until"`
}

// EncodeIntegrityDeliveryPermit prepares a private offline authorization.
// Authenticate the recipient and its UID in the verifier's user namespace,
// authorize both exact digests and choose a whole-second start independently.
// The end is exclusive. Never derive the pins from the received pair.
func EncodeIntegrityDeliveryPermit(g IntegrityDeliveryGrant, uid int, until int64) ([]byte, error) {
	from := g.Now.Unix()
	if uid < 0 || uid >= math.MaxUint32 || !validTime(from) || !validTime(until) || g.Now.Nanosecond() != 0 ||
		until <= from || until-from > int64(v5.MaxSnapshotLifetime/time.Second) ||
		!validDigest(g.RecipientSHA256) || !validDigest(g.VerifierSHA256) || !validDigest(g.ProofSHA256) {
		return nil, ErrCapsule
	}
	return json.Marshal(deliveryPermit{Schema: integrityPermitSchema, UID: uid, RecipientSHA256: g.RecipientSHA256,
		VerifierSHA256: g.VerifierSHA256, ProofSHA256: g.ProofSHA256, From: from, Until: until})
}

// ResolveIntegrityDeliveryPermit checks the canonical protected permit at
// one lookup. This cannot authenticate a person, discover a revocation or
// establish the authority of an untrusted file.
func ResolveIntegrityDeliveryPermit(data []byte, uid int, now time.Time) (IntegrityDeliveryGrant, error) {
	var p deliveryPermit
	if len(data) == 0 || len(data) > MaxIntegrityPermitBytes || json.Unmarshal(data, &p) != nil ||
		uid != p.UID || now.Unix() < p.From || now.Unix() >= p.Until {
		return IntegrityDeliveryGrant{}, ErrCapsule
	}
	g := IntegrityDeliveryGrant{RecipientSHA256: p.RecipientSHA256, VerifierSHA256: p.VerifierSHA256,
		ProofSHA256: p.ProofSHA256, Now: time.Unix(p.From, 0)}
	canonical, err := EncodeIntegrityDeliveryPermit(g, uid, p.Until)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, data) {
		return IntegrityDeliveryGrant{}, ErrCapsule
	}
	g.Now = now
	return g, nil
}
