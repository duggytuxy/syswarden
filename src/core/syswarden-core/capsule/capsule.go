package capsule

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"

	v5 "syswarden-core/contracts/v5"
)

const (
	trustDomain   = "syswarden/evidence-key/v1\x00"
	capsuleDomain = "syswarden/response-evidence/v1\x00"
	headerSize    = len(capsuleDomain) + 8
	MaxBytes      = 1024
	lastSecond    = 253402300799 // Last Unix second in year 9999.
)

var (
	ErrTrust   = errors.New("evidence trust is missing, invalid or no longer current")
	ErrCapsule = errors.New("capsule does not match the authorized evidence and signer")
)

type KeyStatus byte

const (
	Active  KeyStatus = 1
	Revoked KeyStatus = 2
)

// Snapshot binds one evidence signer to one exact epoch and control. All
// time intervals are half-open and use positive Unix seconds.
type Snapshot struct {
	Identity            v5.NodeIdentity
	Scope               v5.ControlScope
	Signer              ed25519.PublicKey
	Generation          uint64
	NotBefore, NotAfter int64
	AsOf, FreshUntil    int64
	Status              KeyStatus
}

// Trust requires independent provisioning of Root and SnapshotSHA256, the
// lowercase digest of the current SnapshotSigningMessage. Never derive either
// pin from the supplied snapshot or capsule during verification.
type Trust struct {
	Root           ed25519.PublicKey
	SnapshotSHA256 string
	Snapshot       Snapshot
	Signature      []byte
}

func validTime(seconds int64) bool {
	return seconds > 0 && seconds <= lastSecond
}

// Callers validate times before framing. Guard the signed conversion here
// too, so no negative timestamp can be serialized as a large unsigned value.
func appendSeconds(b []byte, seconds int64) []byte {
	if seconds < 0 {
		return nil
	}
	return binary.BigEndian.AppendUint64(b, uint64(seconds))
}

func validKey(key ed25519.PublicKey) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	var empty, identity [ed25519.PublicKeySize]byte
	identity[0] = 1
	k := [ed25519.PublicKeySize]byte(key)
	return k != empty && k != identity
}

func (s Snapshot) grant() []byte {
	id := sha256.Sum256(s.Signer)
	b := append([]byte{}, id[:]...)
	b = binary.BigEndian.AppendUint64(b, s.Generation)
	b = appendSeconds(b, s.NotBefore)
	b = appendSeconds(b, s.NotAfter)
	return append(b, scopeDigest(s.Identity, s.Scope)...)
}

func signingMessage(domain string, payload []byte) []byte {
	h := sha256.Sum256(payload)
	prefix := binary.BigEndian.AppendUint64([]byte(domain), uint64(len(payload)))
	return append(append(prefix, payload...), h[:]...)
}

// SnapshotSigningMessage returns the exact bytes for the offline root to
// sign. The root private key never enters this package.
func SnapshotSigningMessage(s Snapshot) ([]byte, error) {
	if !validKey(s.Signer) || s.Generation == 0 || s.Identity.Validate() != nil ||
		s.Scope.Validate() != nil || !validDigest(s.Scope.TargetSHA256) ||
		!validTime(s.NotBefore) || !validTime(s.NotAfter) || s.NotBefore >= s.NotAfter ||
		!validTime(s.AsOf) || !validTime(s.FreshUntil) || s.AsOf >= s.FreshUntil ||
		(s.Status != Active && s.Status != Revoked) {
		return nil, ErrTrust
	}
	b := s.grant()
	b = appendSeconds(b, s.AsOf)
	b = appendSeconds(b, s.FreshUntil)
	return signingMessage(trustDomain, append(b, byte(s.Status))), nil
}

func (t Trust) check(e Evidence, now int64) error {
	s := t.Snapshot
	msg, err := SnapshotSigningMessage(s)
	if err != nil || !validKey(t.Root) || bytes.Equal(t.Root, s.Signer) ||
		s.Status != Active || s.Identity != e.Identity || s.Scope != e.Scope ||
		now < s.AsOf || now >= s.FreshUntil || now < s.NotBefore || now >= s.NotAfter {
		return ErrTrust
	}
	pin := sha256.Sum256(msg)
	if t.SnapshotSHA256 != hex.EncodeToString(pin[:]) || !ed25519.Verify(t.Root, msg, t.Signature) {
		return ErrTrust
	}
	return nil
}

// Report describes authenticated historical commitments. Complete means every
// applicable observation pair is disclosed. It never asserts upstream coverage,
// an action's success or a continuing effect.
type Report struct {
	Authentic, Complete            bool
	Observation, RollbackResult    Status
	SignedAt, SnapshotAsOf         int64
	ApprovalExpired, EffectExpired bool
}

func manifest(e Evidence, s Snapshot, signedAt int64) []byte {
	b := appendSeconds(nil, signedAt)
	b = append(b, s.grant()...)
	return e.appendTo(b)
}

// Sign is a component helper for an already authorized projection and
// independently provisioned evidence key. It performs no credential storage.
func Sign(e Evidence, t Trust, signedAt int64, signer ed25519.PrivateKey) ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	if err := t.check(e, signedAt); err != nil {
		return nil, err
	}
	if e.State == "expired" && signedAt < e.EffectExpiresAt {
		return nil, ErrEvidence
	}
	if len(signer) != ed25519.PrivateKeySize || !t.Snapshot.Signer.Equal(signer.Public()) ||
		!signer.Equal(ed25519.NewKeyFromSeed(signer.Seed())) {
		return nil, ErrTrust
	}
	body := manifest(e, t.Snapshot, signedAt)
	msg := signingMessage(capsuleDomain, body)
	return append(msg, ed25519.Sign(signer, msg)...), nil
}

// Verify needs only local inputs. Reconstruct the one permitted manifest from
// independent evidence and disclosure choices. No field supplied by the
// capsule selects a key, scope, expected digest or freshness policy.
func Verify(data []byte, expected Evidence, t Trust, now int64) (Report, error) {
	if len(data) < headerSize+8+sha256.Size+ed25519.SignatureSize || len(data) > MaxBytes {
		return Report{}, ErrCapsule
	}
	if err := expected.Validate(); err != nil {
		return Report{}, err
	}
	if err := t.check(expected, now); err != nil {
		return Report{}, err
	}
	stamp := binary.BigEndian.Uint64(data[headerSize:])
	if stamp > lastSecond {
		return Report{}, ErrCapsule
	}
	signedAt := int64(stamp)
	s := t.Snapshot
	if signedAt < s.NotBefore || signedAt > now ||
		(expected.State == "expired" && signedAt < expected.EffectExpiresAt) {
		return Report{}, ErrCapsule
	}
	body := manifest(expected, s, signedAt)
	msg := signingMessage(capsuleDomain, body)
	end := len(data) - ed25519.SignatureSize
	if !bytes.Equal(data[:end], msg) ||
		!ed25519.Verify(s.Signer, msg, data[end:]) {
		return Report{}, ErrCapsule
	}
	o, r := expected.Observation.Status, expected.RollbackResult.Status
	return Report{
		Authentic:   true,
		Complete:    o == Present && (r == Present || r == NotApplicable),
		Observation: o, RollbackResult: r,
		SignedAt: signedAt, SnapshotAsOf: s.AsOf,
		ApprovalExpired: now >= expected.ExpiresAt,
		EffectExpired:   expected.EffectExpiresAt != 0 && now >= expected.EffectExpiresAt,
	}, nil
}
