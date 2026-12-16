package feedreview

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"time"
)

var approvalRejected = errors.New("feed preview approval refused")

// Actor comes from current local authorization. SubjectSHA256 must identify
// one human across aliases, credentials and roles. StepUp attests fresh MFA.
type Actor struct {
	SubjectSHA256 string
	Role          string
	StepUp        bool
}

// Approval binds an immutable preview to the independently authenticated
// actors. ApprovedAt and Until are UTC Unix seconds. Signature is ASN.1 DER
// from the approver's P-256 key over ApprovalDigest.
type Approval struct {
	Proposer, Approver, Executor Actor
	PreviewSHA256                string
	Revision                     uint64
	ApprovedAt, Until            int64
	Signature                    []byte
}

func approvalPin(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s && [sha256.Size]byte(b) != [sha256.Size]byte{}
}

func approvalActors(p, a, e Actor) bool {
	if !p.StepUp || !a.StepUp || !e.StepUp || !approvalPin(p.SubjectSHA256) ||
		!approvalPin(a.SubjectSHA256) || !approvalPin(e.SubjectSHA256) {
		return false
	}
	return (p.Role == "supervisor" || p.Role == "admin") && a.Role == "approver" && e.Role == "admin" &&
		a.SubjectSHA256 != p.SubjectSHA256 && a.SubjectSHA256 != e.SubjectSHA256 &&
		(p.SubjectSHA256 != e.SubjectSHA256 || p.Role == "admin")
}

// ApprovalDigest validates the unsigned statement and returns the digest to
// sign. The versioned encoding uses compact JSON in the field order below.
// Only bounded ASCII strings, integers and booleans enter the statement.
func ApprovalDigest(a Approval) ([sha256.Size]byte, error) {
	const approvalMaxTime = 253402300799 // Last Unix second in year 9999.
	if !approvalActors(a.Proposer, a.Approver, a.Executor) || !approvalPin(a.PreviewSHA256) ||
		a.Revision == 0 || a.Revision == math.MaxUint64 || a.ApprovedAt <= 0 ||
		a.Until <= a.ApprovedAt || a.Until > approvalMaxTime || a.Until-a.ApprovedAt > 300 {
		return [sha256.Size]byte{}, approvalRejected
	}
	body, err := json.Marshal(struct {
		Proposer, Approver, Executor Actor
		PreviewSHA256                string
		Revision                     uint64
		ApprovedAt, Until            int64
	}{a.Proposer, a.Approver, a.Executor, a.PreviewSHA256, a.Revision, a.ApprovedAt, a.Until})
	if err != nil {
		return [sha256.Size]byte{}, approvalRejected
	}
	return sha256.Sum256(append([]byte("syswarden.feed-approval.v1\x00"), body...)), nil
}

// verifyApproval checks offline conformance only. Local authorization supplies
// the current actors and approver key independently of the signed submission.
// Success grants no authority to execute or mutate state.
func verifyApproval(a Approval, preview string, revision uint64, now time.Time, key [91]byte) error {
	const approvalMaxSignature = 72 // Two positive DER-encoded P-256 integers in a sequence.
	if now.Location() != time.UTC || now.Unix() < a.ApprovedAt || now.Unix() >= a.Until ||
		preview != a.PreviewSHA256 || revision != a.Revision ||
		len(a.Signature) == 0 || len(a.Signature) > approvalMaxSignature {
		return approvalRejected
	}
	digest, err := ApprovalDigest(a)
	if err != nil {
		return err
	}
	parsed, err := x509.ParsePKIXPublicKey(key[:])
	pub, ok := parsed.(*ecdsa.PublicKey)
	if err != nil || !ok || pub.Curve != elliptic.P256() {
		return approvalRejected
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil || !bytes.Equal(der, key[:]) || !ecdsa.VerifyASN1(pub, digest[:], a.Signature) {
		return approvalRejected
	}
	return nil
}
