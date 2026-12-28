package incident

import (
	"bytes"
	"encoding/json"
	"testing"

	"syswarden-core/capsule"
)

func TestIndependentIntegrityVerifierProvisioning(t *testing.T) {
	f, scan, _ := monitorScanFixture(t)
	f.evidence.Files = scan.PrivateFiles()
	c := newProofExample(t, f)
	grant := c.permit(ProvisionVerifier)
	raw, err := c.publication.VerifierInput(grant, c.trust)
	if err != nil || len(raw) == 0 || len(raw) > 8192 {
		t.Fatal("missing trusted verifier input", err)
	}
	// Match the existing descriptor verifier's schema and exact field order.
	var input struct {
		Schema   string                      `json:"schema"`
		Expected capsule.IntegrityCommitment `json:"expected"`
		Trust    capsule.Trust               `json:"trust"`
	}
	if err := json.Unmarshal(raw, &input); err != nil || input.Schema != "syswarden.integrity-verifier.v1" ||
		input.Expected != c.grant.Expected {
		t.Fatal("changed the approved verifier input", err)
	}
	if canonical, err := json.Marshal(input); err != nil || !bytes.Equal(raw, canonical) {
		t.Fatal("noncanonical verifier input", err)
	}
	if report, err := capsule.VerifyIntegrity(c.wire, input.Expected, input.Trust, c.grant.Now.Unix()); err != nil ||
		!report.Authentic || !report.Redacted {
		t.Fatal("independent recipient rejected the statement", err)
	}
	for _, secret := range [][]byte{c.signer.Seed(), c.signer, c.wire, f.evidence.Approval.Document,
		f.evidence.Claims[0], []byte(f.evidence.Files[0].Path), []byte(f.dir.Name())} {
		encoded, err := json.Marshal(secret)
		if err != nil || bytes.Contains(raw, secret) || bytes.Contains(raw, encoded[1:len(encoded)-1]) {
			t.Fatal("private evidence or signer material in trusted input", err)
		}
	}
	deny := func(resolve IntegrityResolver, trust capsule.Trust) {
		t.Helper()
		if data, err := c.publication.VerifierInput(resolve, trust); err == nil || data != nil {
			t.Fatal("released unauthorized verifier input")
		}
	}
	for _, op := range []IntegrityOperation{SignRedacted, DisplayPrivate, VerifyPrivate} {
		deny(c.permit(op), c.trust)
	}
	deny(nil, c.trust)
	deny(func() (IntegrityPermit, error) {
		g, err := grant()
		g.Expected.FrameSHA256 = proofSHA256([]byte("other"))
		return g, err
	}, c.trust)
	bad := c.trust
	bad.Signature = bytes.Clone(bad.Signature)
	bad.Signature[0] ^= 1
	deny(grant, bad)
	for _, change := range []string{"revocation", "expiry", "custody"} {
		calls := 0
		deny(func() (IntegrityPermit, error) {
			calls++
			g, err := grant()
			if calls == 2 {
				switch change {
				case "revocation":
					return IntegrityPermit{}, ErrIntegrityRead
				case "expiry":
					g.Now = f.access.ValidUntil
				case "custody":
					replacePublicationFile(t, f.dir, reviewSegmentName+".checkpoint")
				}
			}
			return g, err
		}, c.trust)
		if calls != 2 {
			t.Fatal("missed the final authorization boundary")
		}
	}
}
