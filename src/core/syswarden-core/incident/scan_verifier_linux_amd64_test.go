package incident

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"syswarden-core/capsule"
	"syswarden-core/integrity"
)

func TestVerifierRequiresEntireAcknowledgedScanHistory(t *testing.T) {
	f, history, suffix := incidentScanFixture(t)
	var err error
	f.evidence.Files, _, err = history.Comparison(f.plan.Event)
	if err != nil {
		t.Fatal(err)
	}
	c := newProofExample(t, f)
	reference, err := c.publication.VerifierInput(c.permit(ProvisionVerifier), c.trust)
	if err != nil {
		t.Fatal(err)
	}
	p := c.publication
	p.Evidence.Files = nil
	permit := c.permit(ProvisionScanVerifier)
	raw, err := p.VerifierInputForScans(permit, c.trust, history)
	if err != nil || len(raw) == 0 || !bytes.Equal(raw, reference) {
		t.Fatal("scan audit exposed extra fields or changed the approved commitment", err)
	}
	var recipient struct {
		Expected capsule.IntegrityCommitment `json:"expected"`
		Trust    capsule.Trust               `json:"trust"`
	}
	if err := json.Unmarshal(raw, &recipient); err != nil {
		t.Fatal(err)
	}
	report, err := capsule.VerifyIntegrity(c.wire, recipient.Expected, recipient.Trust, c.grant.Now.Unix())
	if err != nil || !report.Authentic || !report.Redacted {
		t.Fatal("offline recipient rejected the original redacted statement", err)
	}
	deny := func(p IntegrityPublication, resolve IntegrityResolver, h integrity.ScanHistory) {
		t.Helper()
		if raw, err := p.VerifierInputForScans(resolve, c.trust, h); err == nil || raw != nil {
			t.Fatal("released disputed verifier input")
		}
	}
	deny(c.publication, permit, history)
	// The suffix contains the chosen event and the final cursor. It
	// cannot establish the history of the entire committed publication.
	deny(p, permit, suffix)
	deny(p, c.permit(ProvisionVerifier), history)
	if raw, err := c.publication.VerifierInput(permit, c.trust); err == nil || raw != nil {
		t.Fatal("full audit permission allowed bypassing the scan review")
	}
	for _, change := range []string{"revocation", "revision", "rollback", "custody"} {
		calls := 0
		deny(p, func() (IntegrityPermit, error) {
			calls++
			g, err := permit()
			if calls == 3 {
				switch change {
				case "revocation":
					return IntegrityPermit{}, ErrIntegrityRead
				case "revision":
					g.Expected.Revision++
				case "rollback":
					g.Now = g.Now.Add(-time.Nanosecond)
				case "custody":
					replacePublicationFile(t, f.dir, reviewSegmentName+".checkpoint")
				}
			}
			return g, err
		}, history)
		if calls != 3 {
			t.Fatal("missing authorization after scan replay", change)
		}
	}
}
