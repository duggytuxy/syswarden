package capsule

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"time"

	v5 "syswarden-core/contracts/v5"
)

const (
	integrityTrustDomain = "syswarden/integrity-evidence-key/v1\x00"
	integrityDomain      = "syswarden/integrity-evidence/v1\x00"
	integrityHeaderSize  = len(integrityDomain) + 8
)

var ErrIntegrityCommitment = errors.New("invalid integrity review commitment")

// IntegrityCommitment is a private, independently reconstructed projection.
// InputsSHA256 binds the selected claims and supplemental records even when
// different inputs would produce the same displayed review.
type IntegrityCommitment struct {
	Identity                                       v5.NodeIdentity
	SelectionSHA256, JournalSHA256, BaselineSHA256 string
	EventSHA256, FrameSHA256, InputsSHA256         string
	Revision                                       uint64
	ValidFrom, ValidUntil                          int64
}

func (e IntegrityCommitment) pins() [6]string {
	return [6]string{e.SelectionSHA256, e.JournalSHA256, e.BaselineSHA256,
		e.EventSHA256, e.FrameSHA256, e.InputsSHA256}
}

// Validate checks shape and bounds only. The caller must authorize disclosure
// and recover the exact review and its inputs from independently trusted state.
func (e IntegrityCommitment) Validate() error {
	if e.Identity.Validate() != nil || e.Revision == 0 || e.Revision == math.MaxUint64 ||
		!validTime(e.ValidFrom) || !validTime(e.ValidUntil) || e.ValidFrom >= e.ValidUntil ||
		e.ValidUntil-e.ValidFrom > int64(v5.MaxSnapshotLifetime/time.Second) {
		return ErrIntegrityCommitment
	}
	for _, pin := range e.pins() {
		if !validDigest(pin) {
			return ErrIntegrityCommitment
		}
	}
	return nil
}

// IntegrityScope limits a grant to one exact review selection.
func IntegrityScope(selectionSHA256 string) v5.ControlScope {
	return v5.ControlScope{
		ControlID: "integrity-review", TargetRef: "integrity-selection",
		TargetSHA256: selectionSHA256, OwnerID: "integrity-evidence",
	}
}

// IntegritySnapshotSigningMessage returns the root signing bytes for an
// integrity grant. Provision the SHA-256 of these bytes independently in
// Trust.SnapshotSHA256, along with the trusted root public key.
func IntegritySnapshotSigningMessage(s Snapshot) ([]byte, error) {
	if s.Scope != IntegrityScope(s.Scope.TargetSHA256) {
		return nil, ErrTrust
	}
	// Reuse the canonical v1 snapshot payload and its validation. Only
	// the purpose prefix differs, so signatures cannot cross profiles.
	msg, err := SnapshotSigningMessage(s)
	if err != nil {
		return nil, err
	}
	return append([]byte(integrityTrustDomain), msg[len(trustDomain):]...), nil
}

func (t Trust) checkIntegrity(e IntegrityCommitment, signedAt, now int64) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if signedAt < e.ValidFrom || signedAt > now || now >= e.ValidUntil {
		return ErrCapsule
	}
	s := t.Snapshot
	msg, err := IntegritySnapshotSigningMessage(s)
	if err != nil || !validKey(t.Root) || bytes.Equal(t.Root, s.Signer) ||
		s.Status != Active || s.Identity != e.Identity || s.Scope != IntegrityScope(e.SelectionSHA256) ||
		signedAt < s.NotBefore || now >= s.NotAfter || signedAt < s.AsOf || now >= s.FreshUntil {
		return ErrTrust
	}
	pin := sha256.Sum256(msg)
	if t.SnapshotSHA256 != hex.EncodeToString(pin[:]) || !ed25519.Verify(t.Root, msg, t.Signature) {
		return ErrTrust
	}
	return nil
}

func integrityMessage(e IntegrityCommitment, s Snapshot, signedAt int64) []byte {
	b := appendSeconds(nil, signedAt)
	b = append(b, s.grant()...)
	b = binary.BigEndian.AppendUint64(b, e.Revision)
	b = appendSeconds(b, e.ValidFrom)
	b = appendSeconds(b, e.ValidUntil)
	b = append(b, byte(Redacted))
	for _, pin := range e.pins() {
		b = append(b, commitment(pin)...)
	}
	return signingMessage(integrityDomain, b)
}

// EncodeIntegrityVerifierInput encodes the offline verifier's private
// trusted input from independently approved commitments and public trust.
// It accepts no proof or signing secret. The authority must authorize this
// disclosure separately and protect these bytes apart from the proof.
func EncodeIntegrityVerifierInput(expected IntegrityCommitment, t Trust, now int64) ([]byte, error) {
	if err := t.checkIntegrity(expected, now, now); err != nil {
		return nil, err
	}
	data, err := json.Marshal(struct {
		Schema   string              `json:"schema"`
		Expected IntegrityCommitment `json:"expected"`
		Trust    Trust               `json:"trust"`
	}{"syswarden.integrity-verifier.v1", expected, t})
	if err != nil || len(data) > 8192 {
		return nil, ErrTrust
	}
	return data, nil
}

// SignIntegrity signs a digest-only statement for a previously authorized
// review. No review text, raw digest, identity or signing key is exported.
func SignIntegrity(e IntegrityCommitment, t Trust, signedAt int64, signer ed25519.PrivateKey) ([]byte, error) {
	if err := t.checkIntegrity(e, signedAt, signedAt); err != nil {
		return nil, err
	}
	if len(signer) != ed25519.PrivateKeySize || !t.Snapshot.Signer.Equal(signer.Public()) ||
		!signer.Equal(ed25519.NewKeyFromSeed(signer.Seed())) {
		return nil, ErrTrust
	}
	msg := integrityMessage(e, t.Snapshot, signedAt)
	return append(msg, ed25519.Sign(signer, msg)...), nil
}

// IntegrityReport authenticates only the redacted historical statement.
// It establishes neither completeness, causality nor enforcement.
type IntegrityReport struct {
	Authentic, Redacted    bool
	SignedAt, SnapshotAsOf int64
}

// VerifyIntegrity reconstructs the exact signed bytes offline. Only the
// signing time is read from the capsule. The current snapshot must cover
// both signing and verification, as must the disclosure interval.
func VerifyIntegrity(data []byte, expected IntegrityCommitment, t Trust, now int64) (IntegrityReport, error) {
	if len(data) < integrityHeaderSize+8+sha256.Size+ed25519.SignatureSize || len(data) > MaxBytes {
		return IntegrityReport{}, ErrCapsule
	}
	stamp := binary.BigEndian.Uint64(data[integrityHeaderSize:])
	if stamp > lastSecond {
		return IntegrityReport{}, ErrCapsule
	}
	signedAt := int64(stamp)
	if err := t.checkIntegrity(expected, signedAt, now); err != nil {
		return IntegrityReport{}, err
	}
	msg := integrityMessage(expected, t.Snapshot, signedAt)
	end := len(data) - ed25519.SignatureSize
	if !bytes.Equal(data[:end], msg) || !ed25519.Verify(t.Snapshot.Signer, msg, data[end:]) {
		return IntegrityReport{}, ErrCapsule
	}
	return IntegrityReport{
		Authentic: true, Redacted: true, SignedAt: signedAt, SnapshotAsOf: t.Snapshot.AsOf,
	}, nil
}
