package v5_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/fleetconsole"
)

func TestFleetConsoleRender(t *testing.T) {
	view, now, reports, grant := v5.SyntheticFleetInputs(t, false)
	raw, err := fleetconsole.RenderRates(view, now, reports, grant, syntheticAccess(now, grant))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	cards := strings.Split(s, "<article>")
	if len(cards) != 4 || !strings.Contains(cards[0], ">Internal</p>") {
		t.Fatal("selection")
	}
	for i, words := range [][]string{
		{"Reporting coverage", "100.00<em>%", "12 of 12 eligible", "quality present"},
		{"Verified protection", "75.00<em>%", "9 of 12 eligible", "quality partial", "Unknown</dt><dd>8.33%", "Stale</dt><dd>8.33%", "Other outcome</dt><dd>8.33%"},
		{"Policy conformity", "90.00<em>%", "9 of 10 eligible", "quality present", "Excluded</dt><dd>2<", "Other outcome</dt><dd>10.00%"},
	} {
		for _, word := range words {
			if !strings.Contains(cards[i+1], word) {
				t.Fatalf("wrong card %d, missing %q", i, word)
			}
		}
	}
	for _, secret := range []string{"node.simulated.", grant.Selection.Ref, grant.Scope.SHA256, grant.Policy.Ref, grant.Reporting.SHA256, reports[0].Snapshot.CollectorID, "<script", "http:", "https:", "ZgotmplZ"} {
		if strings.Contains(s, secret) {
			t.Fatal("unwanted content")
		}
	}
	access := syntheticAccess(now, grant)
	for _, pin := range [][sha256.Size]byte{access.Session.SessionSHA256, access.Session.Principal.IssuerSHA256, access.Session.Principal.SubjectSHA256} {
		if strings.Contains(s, hex.EncodeToString(pin[:])) {
			t.Fatal("disclosed a session or identity reference")
		}
	}
	access.Session.Revoked = true
	if got, err := fleetconsole.RenderRates(view, now, reports, grant, access); got != nil || err != v5.ErrFleetRatePanel {
		t.Fatal("revocation did not withhold the entire page")
	}
	grant.ReadBreakdown = false
	if got, err := fleetconsole.RenderRates(view, now, reports, grant, syntheticAccess(now, grant)); got != nil || err != v5.ErrFleetRatePanel {
		t.Fatal("unapproved disclosure")
	}
	view, now, reports, grant = v5.SyntheticFleetInputs(t, true)
	withheld, err := fleetconsole.RenderRates(view, now, reports, grant, syntheticAccess(now, grant))
	if err != nil {
		t.Fatal(err)
	}
	_, third, ok := strings.Cut(string(withheld), "Policy conformity")
	third, _, end := strings.Cut(third, "</article>")
	if !ok || !end || !strings.Contains(third, "Not available") || strings.Contains(third, "%") || strings.Contains(third, "9 of 10") || strings.Contains(third, "stroke-dasharray") {
		t.Fatal("under-threshold outcome disclosed")
	}
}

func syntheticAccess(now time.Time, grant v5.FleetRateGrant) fleetconsole.Access {
	principal := fleetconsole.Principal{
		Profile:       "oidc",
		IssuerSHA256:  sha256.Sum256([]byte("synthetic console issuer")),
		SubjectSHA256: sha256.Sum256([]byte("synthetic console subject")),
	}
	id := sha256.Sum256([]byte("synthetic console session reference"))
	return fleetconsole.Access{
		Session: fleetconsole.SessionEvidence{
			Principal: principal, SessionSHA256: id, Role: "read-only", Policy: grant.Policy,
			Verified: true, Method: "password-totp",
			IssuedAt: now.Add(-time.Hour), AuthenticatedAt: now.Add(-time.Hour),
			LastInteraction: now.Add(-time.Minute), CheckedAt: now, ExpiresAt: now.Add(time.Hour),
		},
		Policy: fleetconsole.ReadPolicy{
			Principal: principal, SessionSHA256: id, Role: "read-only", Grant: grant,
			Enabled: true, AllowPasswordTOTP: true,
		},
	}
}
