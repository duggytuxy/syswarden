package feedreview

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"math"
	"strings"
	"testing"
	"time"
)

func approvalFixture() Approval {
	return Approval{
		Proposer:      Actor{SubjectSHA256: strings.Repeat("a", 64), Role: "supervisor", StepUp: true},
		Approver:      Actor{SubjectSHA256: strings.Repeat("b", 64), Role: "approver", StepUp: true},
		Executor:      Actor{SubjectSHA256: strings.Repeat("c", 64), Role: "admin", StepUp: true},
		PreviewSHA256: strings.Repeat("d", 64), Revision: 7,
		ApprovedAt: 1735689600, Until: 1735689900,
	}
}

func approvalSign(t *testing.T, a Approval) (Approval, [91]byte) {
	t.Helper()
	digest, err := ApprovalDigest(a)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil || len(der) != 91 {
		t.Fatal("invalid fixture public key", err)
	}
	a.Signature, err = ecdsa.SignASN1(rand.Reader, private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return a, [91]byte(der)
}

func TestFeedApprovalStatement(t *testing.T) {
	a, key := approvalSign(t, approvalFixture())
	// Pin the domain and canonical unsigned statement even after signing.
	const want = "1339af24f6831064d5b1aeb28aab4d8c099b561ee6c7f72eefb2f2e718bdd447"
	got, err := ApprovalDigest(a)
	if err != nil || hex.EncodeToString(got[:]) != want {
		t.Fatal("approval encoding changed", err)
	}
	now := time.Unix(a.ApprovedAt+1, 0).UTC()
	for _, tc := range []struct {
		name   string
		change func(*Approval)
	}{
		{"proposer", func(b *Approval) { b.Proposer.SubjectSHA256 = strings.Repeat("e", 64) }},
		{"role", func(b *Approval) { b.Proposer.Role = "admin" }},
		{"approver", func(b *Approval) { b.Approver.SubjectSHA256 = strings.Repeat("e", 64) }},
		{"executor", func(b *Approval) { b.Executor.SubjectSHA256 = strings.Repeat("e", 64) }},
		{"preview", func(b *Approval) { b.PreviewSHA256 = strings.Repeat("e", 64) }},
		{"revision", func(b *Approval) { b.Revision++ }},
		{"approved-at", func(b *Approval) { b.ApprovedAt++ }},
		{"until", func(b *Approval) { b.Until-- }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := a
			tc.change(&b)
			if _, err := ApprovalDigest(b); err != nil {
				t.Fatal("expected a well-formed alternate statement", err)
			}
			if verifyApproval(b, b.PreviewSHA256, b.Revision, now, key) == nil {
				t.Fatal("signature accepted for altered statement")
			}
		})
	}
}

func TestFeedApprovalPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Approval)
	}{
		{"read-only-proposer", func(a *Approval) { a.Proposer.Role = "read-only" }},
		{"read-only-approver", func(a *Approval) { a.Approver.Role = "read-only" }},
		{"read-only-executor", func(a *Approval) { a.Executor.Role = "read-only" }},
		{"approver-proposes", func(a *Approval) { a.Proposer.Role = "approver" }},
		{"admin-approves", func(a *Approval) { a.Approver.Role = "admin" }},
		{"supervisor-executes", func(a *Approval) { a.Executor.Role = "supervisor" }},
		{"self-approval", func(a *Approval) { a.Approver.SubjectSHA256 = a.Proposer.SubjectSHA256 }},
		{"executor-approves", func(a *Approval) { a.Approver.SubjectSHA256 = a.Executor.SubjectSHA256 }},
		{"conflicting-roles", func(a *Approval) { a.Proposer.SubjectSHA256 = a.Executor.SubjectSHA256 }},
		{"proposer-mfa", func(a *Approval) { a.Proposer.StepUp = false }},
		{"approver-mfa", func(a *Approval) { a.Approver.StepUp = false }},
		{"executor-mfa", func(a *Approval) { a.Executor.StepUp = false }},
		{"missing-subject", func(a *Approval) { a.Proposer.SubjectSHA256 = "" }},
		{"uppercase-subject", func(a *Approval) { a.Approver.SubjectSHA256 = strings.Repeat("B", 64) }},
		{"zero-subject", func(a *Approval) { a.Executor.SubjectSHA256 = strings.Repeat("0", 64) }},
		{"invalid-preview", func(a *Approval) { a.PreviewSHA256 = strings.Repeat("z", 64) }},
		{"zero-preview", func(a *Approval) { a.PreviewSHA256 = strings.Repeat("0", 64) }},
		{"zero-revision", func(a *Approval) { a.Revision = 0 }},
		{"exhausted-revision", func(a *Approval) { a.Revision = math.MaxUint64 }},
		{"missing-time", func(a *Approval) { a.ApprovedAt, a.Until = 0, 1 }},
		{"zero-window", func(a *Approval) { a.Until = a.ApprovedAt }},
		{"negative-window", func(a *Approval) { a.Until = a.ApprovedAt - 1 }},
		{"long-window", func(a *Approval) { a.Until++ }},
		{"out-of-range", func(a *Approval) { a.ApprovedAt, a.Until = math.MaxInt64-1, math.MaxInt64 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := approvalFixture()
			tc.change(&a)
			if _, err := ApprovalDigest(a); err == nil {
				t.Fatal("invalid statement accepted for signing")
			}
		})
	}
}

func TestFeedApprovalWindow(t *testing.T) {
	a, key := approvalSign(t, approvalFixture())
	start, end := time.Unix(a.ApprovedAt, 0).UTC(), time.Unix(a.Until, 0).UTC()
	for _, tc := range []struct {
		name  string
		at    time.Time
		valid bool
	}{
		{"early", start.Add(-time.Nanosecond), false},
		{"start", start, true},
		{"last-instant", end.Add(-time.Nanosecond), true},
		{"expired", end, false},
		{"non-UTC", start.In(time.FixedZone("local", 3600)), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyApproval(a, a.PreviewSHA256, a.Revision, tc.at, key); (err == nil) != tc.valid {
				t.Fatal("unexpected approval window decision", err)
			}
		})
	}
	a.Proposer = a.Executor
	a.Until = a.ApprovedAt + 1
	a, key = approvalSign(t, a)
	if err := verifyApproval(a, a.PreviewSHA256, a.Revision, start, key); err != nil {
		t.Fatal("same admin may propose and execute with independent approval", err)
	}
}

func TestFeedApprovalTrustAndSignature(t *testing.T) {
	a, key := approvalSign(t, approvalFixture())
	_, other := approvalSign(t, a)
	now := time.Unix(a.ApprovedAt, 0).UTC()
	if verifyApproval(a, strings.Repeat("e", 64), a.Revision, now, key) == nil ||
		verifyApproval(a, a.PreviewSHA256, a.Revision+1, now, key) == nil ||
		verifyApproval(a, a.PreviewSHA256, a.Revision, now, other) == nil ||
		verifyApproval(a, a.PreviewSHA256, a.Revision, now, [91]byte{}) == nil {
		t.Fatal("stale preview, revision or key accepted")
	}
	for _, sig := range [][]byte{nil, a.Signature[1:], append(a.Signature, 0), make([]byte, 73)} {
		b := a
		b.Signature = sig
		if verifyApproval(b, b.PreviewSHA256, b.Revision, now, key) == nil {
			t.Fatal("invalid signature accepted")
		}
	}
}
