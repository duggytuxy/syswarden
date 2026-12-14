// Package peerread verifies selected collector statements for inactive,
// read-only fleet views. It implements neither node admission nor transport.
package peerread

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/fleetregistry"
)

const (
	MaxPeers     = v5.MaxNodeStateInventoryBytes / v5.MaxDocumentBytes
	MaxParallel  = 32
	MaxRefresh   = 10 * time.Second
	MaxAge       = 90 * time.Second
	maxSignature = 72 // Two positive DER-encoded P-256 integers in a sequence.
)

var (
	ErrAuthority    = errors.New("peer read authority unavailable or changed")
	ErrDisconnected = errors.New("peer collector disconnected")
	ErrBusy         = errors.New("peer refresh in progress")
	ErrConfig       = errors.New("invalid peer reader configuration")
)

// Trust binds one viewer's independently approved, full-row read scope. Advance
// Revision for any change of viewer, membership, policy, key or registry. The
// collector key is canonical P-256 SPKI DER, separate from all node keys.
type Trust struct {
	Revision              uint64
	Scope                 v5.RateReference
	Expected              v5.NodeRegistryContinuityContext
	CollectorID           string
	CollectorKey          [91]byte
	ValidFrom, ValidUntil time.Time
	MaxReportAge          time.Duration
}

// Peer pins a committed selection. IssuedAt is the original collector challenge
// time. A member without a selected report has a zero sequence and time.
type Peer struct {
	Member   v5.NodeStateInventoryMember
	Sequence uint64
	IssuedAt time.Time
}

// Authorization is supplied by the trusted local read authority, never Fetch.
// The ordered population covers the complete authorized subset of active nodes.
type Authorization struct {
	Trust    Trust
	Snapshot fleetregistry.Snapshot
	Peers    []Peer
}

// Report is the only input from Fetch. A node upload cannot stand in for this
// signed collector statement. Signature is ASN.1 DER over statementDigest.
type Report struct {
	Document  []byte
	Signature []byte
}

// The signed selection binds canonical snapshot bytes through its SHA-256.
// Only validated, bounded, UTC-normalized inputs reach this function.
func statementDigest(t Trust, p Peer) ([sha256.Size]byte, error) {
	data, err := json.Marshal(struct {
		Trust Trust
		Peer  Peer
	}{t, p})
	if err != nil {
		return [sha256.Size]byte{}, ErrAuthority
	}
	return sha256.Sum256(append([]byte("syswarden.peer-read.v1\x00"), data...)), nil
}

func (a Authorization) inventory(now time.Time) v5.NodeStateInventoryContext {
	return v5.NodeStateInventoryContext{
		Scope: a.Trust.Scope, Membership: a.Snapshot.Checkpoint.Snapshot,
		Policy: a.Snapshot.Generation.Policy, Now: now, MaxReportAge: a.Trust.MaxReportAge,
	}
}

func utcTime(t time.Time) bool {
	return t.Location() == time.UTC && t.Year() >= 1970 && t.Year() <= 9999
}

func (a Authorization) validate(now time.Time) (*ecdsa.PublicKey, error) {
	t, s := a.Trust, a.Snapshot
	if len(a.Peers) > MaxPeers || t.Revision == 0 || !utcTime(t.ValidFrom) || !utcTime(t.ValidUntil) ||
		now.Before(t.ValidFrom) || !now.Before(t.ValidUntil) || t.MaxReportAge <= 0 || t.MaxReportAge > MaxAge ||
		len(t.CollectorID) == 0 || len(t.CollectorID) > v5.MaxIdentifierBytes {
		return nil, ErrAuthority
	}
	if _, err := v5.NodeRegistryReadContext(s.Generation, s.Checkpoint, s.Registry, t.Expected, now); err != nil {
		return nil, ErrAuthority
	}
	parsed, err := x509.ParsePKIXPublicKey(t.CollectorKey[:])
	key, ok := parsed.(*ecdsa.PublicKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, ErrAuthority
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil || !bytes.Equal(der, t.CollectorKey[:]) {
		return nil, ErrAuthority
	}
	sum := sha256.Sum256(der)
	pin := hex.EncodeToString(sum[:])
	active := make(map[v5.NodeIdentity]bool)
	for _, m := range s.Registry.Members() {
		for _, slot := range m.Transport {
			if slot.Grant.PublicKeySHA256 == pin {
				return nil, ErrAuthority
			}
		}
		for _, slot := range m.Producers {
			if slot.Grant.PublicKeySHA256 == pin {
				return nil, ErrAuthority
			}
		}
		if m.Status == "active" {
			active[m.Identity] = true
		}
	}
	members := make([]v5.NodeStateInventoryMember, len(a.Peers))
	for i, p := range a.Peers {
		m := p.Member
		if m.Identity.Validate() != nil || !active[m.Identity] {
			return nil, ErrAuthority
		}
		delete(active, m.Identity)
		if m.Selection == (v5.NodeStateSelection{}) {
			if p.Sequence != 0 || !p.IssuedAt.IsZero() {
				return nil, ErrAuthority
			}
		} else if p.Sequence == 0 || !utcTime(p.IssuedAt) || p.IssuedAt.After(now) ||
			p.IssuedAt.Before(t.ValidFrom) || m.Selection.CollectorID != t.CollectorID {
			return nil, ErrAuthority
		}
		members[i] = m
	}
	// Reuse the shared grammar and total population checks before any fetch.
	if _, err := v5.ResolveNodeStateInventory(a.inventory(now), members, nil); err != nil {
		return nil, ErrAuthority
	}
	return key, nil
}

func (r *Reader) authorize() (Authorization, *ecdsa.PublicKey, time.Time, error) {
	a, err := r.current()
	now := r.now().UTC()
	if err != nil || now.Before(r.lastTime) || len(a.Peers) > MaxPeers {
		return Authorization{}, nil, time.Time{}, ErrAuthority
	}
	r.lastTime = now
	a.Peers = slices.Clone(a.Peers)
	key, err := a.validate(now)
	if err != nil {
		return Authorization{}, nil, time.Time{}, err
	}
	return a, key, now, nil
}
