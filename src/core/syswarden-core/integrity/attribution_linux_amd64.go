package integrity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	contracts "syswarden-core/contracts/v5"
)

const (
	PackageSchema            = "syswarden.integrity-package.v1"
	MaxPackageStatementBytes = 4096
	PackageLifetime          = 5 * time.Minute
	packageDomain            = "syswarden/integrity/package/v1\x00"
)

var ErrPackageStatement = errors.New("invalid package attribution statement")

// PackageAuthority comes from trusted enrollment for one manager and scope.
// The resolver must check revocation and key provenance independently of the
// statement. The interval includes From and excludes Until.
type PackageAuthority struct {
	ScopeSHA256, Manager, KeyID string
	PublicKey                   ed25519.PublicKey
	From, Until                 time.Time
}

// PackageEvidence combines an untrusted signed statement with independently
// supplied authority and a pinned digest of an authenticated transaction.
// Never populate the latter two from the statement or a package name.
type PackageEvidence struct {
	Document, Signature []byte
	Authority           PackageAuthority `json:"-"`
	TransactionSHA256   string           `json:"-"`
}

// PackageStatement links one observed change to a transaction. It confers no
// permission to replace a baseline, to suppress drift or to perform an action.
type PackageStatement struct {
	Schema            string                 `json:"schema"`
	Identity          contracts.NodeIdentity `json:"identity"`
	ScopeSHA256       string                 `json:"scope_sha256"`
	Generation        string                 `json:"generation"`
	RecordSHA256      string                 `json:"record_sha256"`
	ChangeSHA256      string                 `json:"change_sha256"`
	Manager           string                 `json:"manager"`
	TransactionSHA256 string                 `json:"transaction_sha256"`
	KeyID             string                 `json:"key_id"`
	SignerSHA256      string                 `json:"signer_sha256"`
	IssuedAt          string                 `json:"issued_at"`
	ExpiresAt         string                 `json:"expires_at"`
}

func validPackageManager(s string) bool {
	return s == "deb" || s == "rpm" || s == "apk"
}

func validPackageDigest(s string) bool {
	return validHash(s) && s != strings.Repeat("0", 64)
}

func decodePackageStatement(document []byte) (PackageStatement, time.Time, time.Time, error) {
	var p PackageStatement
	if len(document) == 0 || len(document) > MaxPackageStatementBytes || json.Unmarshal(document, &p) != nil {
		return PackageStatement{}, time.Time{}, time.Time{}, ErrPackageStatement
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, document) || p.Schema != PackageSchema ||
		p.Identity.Validate() != nil || !identifier(p.KeyID) ||
		!decimal(p.Generation, math.MaxUint64) || p.Generation == "0" ||
		!validPackageManager(p.Manager) {
		return PackageStatement{}, time.Time{}, time.Time{}, ErrPackageStatement
	}
	for _, digest := range []string{p.ScopeSHA256, p.RecordSHA256, p.ChangeSHA256, p.TransactionSHA256, p.SignerSHA256} {
		if !validPackageDigest(digest) {
			return PackageStatement{}, time.Time{}, time.Time{}, ErrPackageStatement
		}
	}
	start, e1 := time.Parse(time.RFC3339Nano, p.IssuedAt)
	end, e2 := time.Parse(time.RFC3339Nano, p.ExpiresAt)
	if e1 != nil || e2 != nil || start.Year() < 1970 || start.UTC().Format(time.RFC3339Nano) != p.IssuedAt ||
		end.UTC().Format(time.RFC3339Nano) != p.ExpiresAt || !end.After(start) || end.Sub(start) > PackageLifetime {
		return PackageStatement{}, time.Time{}, time.Time{}, ErrPackageStatement
	}
	return p, start, end, nil
}

// PackageSigningMessage checks the canonical document and returns owned bytes
// for an external Ed25519 signer. The signer must separately establish the
// native transaction, approved head and exact observed change.
func PackageSigningMessage(document []byte) ([]byte, error) {
	if _, _, _, err := decodePackageStatement(document); err != nil {
		return nil, err
	}
	return append([]byte(packageDomain), document...), nil
}

// attributeChange consumes the independently verified baseline head, current
// wall time and exact change digest. Missing or invalid evidence never explains
// a drift. A verified link does not establish exclusive causality.
func attributeChange(proof *PackageEvidence, scope Scope, head Head, changeSHA256 string, now time.Time, operatorKey ed25519.PublicKey) (manager, transactionSHA256 string) {
	if proof == nil || now.IsZero() || len(operatorKey) != ed25519.PublicKeySize || len(proof.Signature) != ed25519.SignatureSize {
		return "unknown", ""
	}
	a := proof.Authority
	if len(a.PublicKey) != ed25519.PublicKeySize || bytes.Equal(a.PublicKey, operatorKey) ||
		a.From.IsZero() || now.Before(a.From) || !now.Before(a.Until) {
		return "unknown", ""
	}
	initial, err := InitialHead(scope)
	if err != nil || head.Generation == 0 || head.RecordSHA256 == initial.RecordSHA256 ||
		head.ScopeSHA256 != initial.ScopeSHA256 || a.ScopeSHA256 != initial.ScopeSHA256 {
		return "unknown", ""
	}
	p, start, end, err := decodePackageStatement(proof.Document)
	if err != nil || p.Identity != scope.Identity || p.ScopeSHA256 != head.ScopeSHA256 ||
		p.Generation != strconv.FormatUint(head.Generation, 10) || p.RecordSHA256 != head.RecordSHA256 ||
		p.ChangeSHA256 != changeSHA256 || p.TransactionSHA256 != proof.TransactionSHA256 ||
		p.Manager != a.Manager || p.KeyID != a.KeyID || p.SignerSHA256 != fingerprint(a.PublicKey) ||
		start.Before(a.From) || end.After(a.Until) || now.Before(start) || !now.Before(end) ||
		!ed25519.Verify(a.PublicKey, append([]byte(packageDomain), proof.Document...), proof.Signature) {
		return "unknown", ""
	}
	return p.Manager, p.TransactionSHA256
}
