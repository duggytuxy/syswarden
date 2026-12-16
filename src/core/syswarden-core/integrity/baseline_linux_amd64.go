// Package integrity provides the inactive Linux AMD64 file baseline component.
// Enrollment, protected head storage and continuous observation belong to callers.
package integrity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	contracts "syswarden-core/contracts/v5"
)

const (
	BaselineSchema   = "syswarden.integrity-baseline.v1"
	MaxBaselineBytes = 48 << 10
	ApprovalLifetime = 5 * time.Minute
	signingDomain    = "syswarden/integrity/approval/v1\x00"
)

var (
	ErrInvalidBaseline = errors.New("invalid file integrity baseline")
	ErrApproval        = errors.New("file integrity approval is not authorized")
	ErrHistory         = errors.New("file integrity approval does not match the protected history")
)

// Scope comes from independent policy. RootID names an enrolled root, not a
// path to open. Changing that root or the selection requires new enrollment.
type Scope struct {
	Identity contracts.NodeIdentity `json:"identity"`
	RootID   string                 `json:"root_id"`
	Root     Root                   `json:"root"`
	Paths    []string               `json:"paths"`
}

// Authority must be resolved from a trusted source, including revocation and
// current operator privileges. Generation bounds are inclusive. Until is exclusive.
type Authority struct {
	Scope                           Scope
	OperatorID, KeyID               string
	PublicKey                       ed25519.PublicKey
	FirstGeneration, LastGeneration uint64
	From, Until                     time.Time
}

// Head binds a scope and an exact signed record. Never derive the expected
// head from the untrusted record it is intended to authenticate.
type Head struct {
	ScopeSHA256  string
	Generation   uint64
	RecordSHA256 string
}

// Statement is a private review document. Its complete canonical encoding,
// including the action and predecessor, is covered by the operator signature.
type Statement struct {
	Schema         string                 `json:"schema"`
	Operation      string                 `json:"operation"`
	Identity       contracts.NodeIdentity `json:"identity"`
	RootID         string                 `json:"root_id"`
	Root           Root                   `json:"root"`
	ScopeSHA256    string                 `json:"scope_sha256"`
	Generation     string                 `json:"generation"`
	PreviousSHA256 string                 `json:"previous_sha256"`
	OperatorID     string                 `json:"operator_id"`
	KeyID          string                 `json:"key_id"`
	SignerSHA256   string                 `json:"signer_sha256"`
	Challenge      string                 `json:"challenge"`
	IssuedAt       string                 `json:"issued_at"`
	ExpiresAt      string                 `json:"expires_at"`
	Files          []File                 `json:"files"`
}

func fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func identifier(s string) bool {
	if len(s) == 0 || len(s) > contracts.MaxIdentifierBytes {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._:-", c)) {
			return false
		}
	}
	return true
}

func validHash(s string) bool {
	if len(s) != sha256.Size*2 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func decimal(s string, max uint64) bool {
	if len(s) > 20 { // Maximum number of decimal digits in a uint64.
		return false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return err == nil && v <= max && strconv.FormatUint(v, 10) == s
}

func validRoot(r Root) bool {
	return decimal(r.Device, math.MaxUint64) && decimal(r.Inode, math.MaxUint64) && r.Inode != "0" &&
		decimal(r.UID, math.MaxUint32) && decimal(r.GID, math.MaxUint32) && decimal(r.Mode, 07777)
}

func scopeDigest(s Scope) (string, error) {
	if s.Identity.Validate() != nil || !identifier(s.RootID) || !validRoot(s.Root) || !validatePaths(s.Paths) {
		return "", ErrInvalidBaseline
	}
	b, err := json.Marshal(s)
	if err != nil {
		return "", ErrInvalidBaseline
	}
	return fingerprint(append([]byte("syswarden/integrity/scope/v1\x00"), b...)), nil
}

// InitialHead is for an independently authorized, empty history only.
// Neither missing storage nor a failed open is permission to bootstrap.
func InitialHead(scope Scope) (Head, error) {
	d, err := scopeDigest(scope)
	if err != nil {
		return Head{}, err
	}
	return Head{ScopeSHA256: d, RecordSHA256: fingerprint([]byte("syswarden/integrity/initial/v1\x00" + d))}, nil
}

func (a Authority) check(before Head) error {
	initial, err := InitialHead(a.Scope)
	if err != nil || !identifier(a.OperatorID) || !identifier(a.KeyID) ||
		len(a.PublicKey) != ed25519.PublicKeySize || !a.Until.After(a.From) || a.From.IsZero() ||
		a.FirstGeneration == 0 || a.FirstGeneration > a.LastGeneration {
		return ErrApproval
	}
	if before.ScopeSHA256 != initial.ScopeSHA256 || !validHash(before.RecordSHA256) ||
		(before.Generation == 0) != (before.RecordSHA256 == initial.RecordSHA256) || before.Generation == math.MaxUint64 {
		return ErrHistory
	}
	if before.Generation+1 < a.FirstGeneration || before.Generation+1 > a.LastGeneration {
		return ErrApproval
	}
	return nil
}

func (s Statement) scope() (Scope, error) {
	if !validSelection(s.Files, s.Root, false) {
		return Scope{}, ErrInvalidBaseline
	}
	paths := make([]string, len(s.Files))
	for i, f := range s.Files {
		paths[i] = f.Path
	}
	return Scope{Identity: s.Identity, RootID: s.RootID, Root: s.Root, Paths: paths}, nil
}

// Callers separately validate the path list against the enrolled scope.
// Only an observation may represent an absent entry with a path alone.
func validSelection(files []File, root Root, allowMissing bool) bool {
	if len(files) < 1 || len(files) > MaxFiles {
		return false
	}
	total := uint64(0)
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		if allowMissing && f == (File{Path: f.Path}) {
			continue
		}
		if !validRoot(Root{Device: f.Device, Inode: f.Inode, UID: f.UID, GID: f.GID, Mode: f.Mode}) ||
			f.Device != root.Device || seen[f.Inode] || !decimal(f.Size, MaxFileBytes) ||
			!validHash(f.SHA256) || !validHash(f.XAttrsSHA256) {
			return false
		}
		seen[f.Inode] = true
		size, _ := strconv.ParseUint(f.Size, 10, 64)
		total += size
		if total > MaxTotalBytes {
			return false
		}
	}
	return true
}

func (s Statement) times() (time.Time, time.Time, error) {
	start, e1 := time.Parse(time.RFC3339Nano, s.IssuedAt)
	end, e2 := time.Parse(time.RFC3339Nano, s.ExpiresAt)
	if e1 != nil || e2 != nil || start.Year() < 1970 || start.UTC().Format(time.RFC3339Nano) != s.IssuedAt ||
		end.UTC().Format(time.RFC3339Nano) != s.ExpiresAt || !end.After(start) || end.Sub(start) > ApprovalLifetime {
		return time.Time{}, time.Time{}, ErrInvalidBaseline
	}
	return start, end, nil
}

// DecodeStatement checks the unique wire form only. It never authenticates
// the operator, chooses a key or promotes a reviewed proposal.
func DecodeStatement(document []byte) (Statement, error) {
	var s Statement
	if len(document) == 0 || len(document) > MaxBaselineBytes || json.Unmarshal(document, &s) != nil {
		return Statement{}, ErrInvalidBaseline
	}
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(canonical, document) || s.Schema != BaselineSchema ||
		!identifier(s.OperatorID) || !identifier(s.KeyID) || !validHash(s.SignerSHA256) || !validHash(s.Challenge) ||
		!decimal(s.Generation, math.MaxUint64) || s.Generation == "0" || !validHash(s.PreviousSHA256) ||
		(s.Generation == "1" && s.Operation != "create") || (s.Generation != "1" && s.Operation != "replace") {
		return Statement{}, ErrInvalidBaseline
	}
	if _, _, err = s.times(); err != nil {
		return Statement{}, err
	}
	scope, err := s.scope()
	if err != nil {
		return Statement{}, err
	}
	initial, err := InitialHead(scope)
	if err != nil || initial.ScopeSHA256 != s.ScopeSHA256 || (s.Generation == "1") != (s.PreviousSHA256 == initial.RecordSHA256) {
		return Statement{}, ErrInvalidBaseline
	}
	return s, nil
}

// SigningMessage returns owned bytes for an external authorized signer after
// review. No private key enters the baseline component.
func SigningMessage(document []byte) ([]byte, error) {
	if _, err := DecodeStatement(document); err != nil {
		return nil, err
	}
	return append([]byte(signingDomain), document...), nil
}

func recordDigest(document, signature []byte) [32]byte {
	// The signature is exactly 64 bytes. The entire statement follows it.
	record := append([]byte("syswarden/integrity/record/v1\x00"), signature...)
	return sha256.Sum256(append(record, document...))
}

func authenticate(document, signature []byte, authority Authority, before Head) (Statement, Head, error) {
	if err := authority.check(before); err != nil {
		return Statement{}, Head{}, err
	}
	s, err := DecodeStatement(document)
	if err != nil {
		return Statement{}, Head{}, err
	}
	if s.ScopeSHA256 != before.ScopeSHA256 || s.Generation != strconv.FormatUint(before.Generation+1, 10) ||
		s.PreviousSHA256 != before.RecordSHA256 {
		return Statement{}, Head{}, ErrHistory
	}
	from, until, _ := s.times()
	if s.OperatorID != authority.OperatorID || s.KeyID != authority.KeyID || s.SignerSHA256 != fingerprint(authority.PublicKey) ||
		from.Before(authority.From) || until.After(authority.Until) || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(authority.PublicKey, append([]byte(signingDomain), document...), signature) {
		return Statement{}, Head{}, ErrApproval
	}
	digest := recordDigest(document, signature)
	return s, Head{ScopeSHA256: before.ScopeSHA256, Generation: before.Generation + 1, RecordSHA256: hex.EncodeToString(digest[:])}, nil
}

// VerifyBaseline checks a retained historical approval against both protected
// heads. It grants no current action and makes no live filesystem observation.
func VerifyBaseline(document, signature []byte, authority Authority, before, expected Head) (Statement, error) {
	s, head, err := authenticate(document, signature, authority, before)
	if err != nil {
		return Statement{}, err
	}
	if head != expected {
		return Statement{}, ErrHistory
	}
	return s, nil
}
