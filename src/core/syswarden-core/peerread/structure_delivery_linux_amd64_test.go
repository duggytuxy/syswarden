package peerread_test

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"syswarden-core/alertview"
	"syswarden-core/internal/fleetconsole"
	"syswarden-core/peerread"
)

func structureDelivery(t *testing.T) (peerread.SyntheticStructureBatch, []alertview.TopologyInput, fleetconsole.StructureAccess) {
	t.Helper()
	b := peerread.NewSyntheticStructureBatch(t, "")
	now := b.View.AssessedAt()
	s := fleetconsole.SessionEvidence{Principal: fleetconsole.Principal{Profile: "oidc", IssuerSHA256: sha256.Sum256([]byte("issuer")),
		SubjectSHA256: sha256.Sum256([]byte("subject"))}, Role: "read-only", Policy: b.Policy, SessionSHA256: sha256.Sum256([]byte("session")),
		IssuedAt: now.Add(-time.Minute), AuthenticatedAt: now.Add(-time.Minute), LastInteraction: now, CheckedAt: now, ExpiresAt: now.Add(time.Hour),
		Verified: true, Method: "password-totp"}
	selection, err := b.View.Reference("private.selection")
	if err != nil {
		t.Fatal(err)
	}
	a := fleetconsole.StructureAccess{Session: s, Grant: fleetconsole.StructureGrant{PeerRevision: b.Revision, Principal: s.Principal, SessionSHA256: s.SessionSHA256, Role: s.Role,
		Scope: b.Scope, Policy: b.Policy, Selection: selection, ReadAt: now, ExpiresAt: now.Add(20 * time.Second), Enabled: true,
		AllowPasswordTOTP: true, ReadCounts: true, IncludeForward: true, IncludeDeclared: true}}
	var inputs []alertview.TopologyInput
	for _, sample := range b.Samples {
		inputs = append(inputs, alertview.TopologyInput{Identity: sample.Identity, Wire: sample.Wire})
		a.Pins = append(a.Pins, alertview.TopologyPin{Identity: sample.Identity, Digest: sample.Digest, EarliestUnixMS: sample.EarliestUnixMS})
	}
	return b, inputs, a
}

func TestFleetStructureDeliveryRequiresRecordedPeers(t *testing.T) {
	for _, test := range []string{"authorized", "session", "approver", "scope", "denied", "revoked", "new batch", "substitution", "canceled", "revision", "pin"} {
		t.Run(test, func(t *testing.T) {
			b, inputs, a := structureDelivery(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			end := a.Grant.ReadAt.Add(10 * time.Second)
			switch test {
			case "session":
				end = a.Grant.ReadAt.Add(4 * time.Second)
				a.Session.CheckedAt = end.Add(-time.Minute)
			case "approver":
				a.Session.Role, a.Grant.Role = "approver", "approver"
			case "scope":
				a.Grant.Scope.Ref = "different"
			case "denied":
				a.Grant.IncludeDeclared = false
			}
			if page, err := fleetconsole.RenderStructure(b.View, inputs, func() (fleetconsole.StructureAccess, time.Time, error) {
				return a, b.View.AssessedAt(), nil
			}); err != alertview.ErrUnavailable || page != nil {
				t.Fatal("recorded grant accepted by ordinary renderer")
			}
			calls := 0
			out, err := fleetconsole.RenderPeerStructure(ctx, b.Reader, b.Rows, b.View, inputs, func() (fleetconsole.StructureAccess, error) {
				calls++
				if calls == 2 {
					switch test {
					case "revoked":
						a.Session.Revoked = true
					case "new batch":
						if _, err := b.Reader.Refresh(ctx); err != nil {
							t.Fatal(err)
						}
					case "substitution":
						inputs[0].Wire[0] = '!'
					case "canceled":
						cancel()
					case "revision":
						a.Grant.PeerRevision++
					case "pin":
						a.Pins[0].Digest[0] ^= 1
					}
				}
				return a, nil
			})
			if test != "authorized" && test != "session" {
				if err != alertview.ErrUnavailable || out != nil {
					t.Fatal("unapproved bytes", err)
				}
				return
			}
			if err != nil || calls != 2 {
				t.Fatal("failed delivery", err)
			}
			html := string(out)
			for _, want := range []string{"Firewall structure", "selected collector report", "Selected nodes</dt><dd>3",
				"Review 1 of 3 nodes", "Refresh evidence for 1 of 3 nodes", "All matched</dt><dd>1", end.Format(time.RFC3339Nano)} {
				if !strings.Contains(html, want) {
					t.Fatalf("missing %q", want)
				}
			}
			for _, private := range []string{a.Grant.Scope.SHA256, a.Grant.Selection.SHA256, inputs[0].Identity.NodeID,
				"captured_unix_ms", "<script", "http:", "https:"} {
				if strings.Contains(html, private) {
					t.Fatal("disclosed restricted fields")
				}
			}
		})
	}
}
