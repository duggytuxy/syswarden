package peerread_test

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/fleetconsole"
	"syswarden-core/peerread"
)

func peerBlockFixture(t *testing.T, scenario string) (peerread.SyntheticBlockReview, fleetconsole.BlockAccess) {
	t.Helper()
	b := peerread.NewSyntheticBlockReview(t, scenario)
	now := b.At
	s := fleetconsole.SessionEvidence{Principal: fleetconsole.Principal{Profile: "oidc", IssuerSHA256: sha256.Sum256([]byte("issuer")), SubjectSHA256: sha256.Sum256([]byte("principal"))},
		Role: "read-only", Policy: b.Policy, SessionSHA256: sha256.Sum256([]byte("session")), IssuedAt: now.Add(-time.Minute), AuthenticatedAt: now.Add(-time.Minute),
		LastInteraction: now, CheckedAt: now, ExpiresAt: now.Add(time.Hour), Verified: true, Method: "password-totp"}
	g := fleetconsole.BlockGrant{Peer: b.Binding, Selection: b.Selection, Policy: b.Policy, Principal: s.Principal, SessionSHA256: s.SessionSHA256, Role: s.Role,
		Enabled: true, AllowPasswordTOTP: true, ReadBlock: true, ReadAddress: true, ReadReason: true, ReadControl: true,
		ValidFrom: now, ValidUntil: now.Add(30 * time.Second)}
	g.Selection.AttemptUntil = now.Add(100 * time.Second).Unix()
	return b, fleetconsole.BlockAccess{Session: s, Grant: g}
}

func TestFleetBlockHistoryRequiresBrowserAndPeerAuthorization(t *testing.T) {
	for _, scenario := range []string{"current", "session", "early", "late", "cache", "unrecorded", "denied", "revoked", "canceled", "replaced", "selection", "missing", "pins"} {
		t.Run(scenario, func(t *testing.T) {
			b, a := peerBlockFixture(t, scenario)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			offline := func() (fleetconsole.BlockAccess, time.Time, error) { return a, b.At, nil }
			if page, err := fleetconsole.RenderBlock(b.Records, offline); err == nil || page != nil {
				t.Fatal("offline downgrade")
			}
			if page, err := fleetconsole.ReadBlockPage(ctx, offline, func(context.Context, v5.BlockPins) (v5.BlockRecords, error) {
				t.Error("offline lookup of peer records")
				return b.Records, nil
			}); err == nil || page != nil {
				t.Fatal("offline read")
			}
			deadline := b.At.Add(12 * time.Second)
			switch scenario {
			case "session":
				deadline = b.At.Add(time.Second)
				a.Session.CheckedAt = deadline.Add(-time.Minute)
			case "missing":
				a.Grant.Peer = peerread.BlockBinding{}
			case "denied":
				a.Grant.ReadAddress = false
			}
			calls := 0
			page, err := fleetconsole.RenderPeerBlock(ctx, b.Reader, b.Row, b.Records, func() (fleetconsole.BlockAccess, error) {
				calls++
				if calls == 2 {
					switch scenario {
					case "revoked":
						a.Session.Revoked = true
					case "canceled":
						cancel()
					case "replaced":
						if _, err := b.Reader.Refresh(ctx); err != nil {
							t.Fatal(err)
						}
					case "selection":
						a.Grant.Peer.Report.SnapshotID = "other"
					case "pins":
						a.Grant.Selection.Pins.Control[0] ^= 1
					}
				}
				return a, nil
			})
			if scenario != "current" && scenario != "session" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("unauthorized peer block disclosure")
				}
				return
			}
			if err != nil || calls != 2 {
				t.Fatal("missing authorized review", err)
			}
			html := string(page)
			for _, want := range []string{"same signed collection window", "No evidence is exported", "Review ends by <time>" + deadline.Format(time.RFC3339), "Timeline and deadlines", "Attempt deadline &middot; Reported block expiry",
				`href="#attempt-title"`, `href="#verification-title"`, `href="#verification-link"`, `href="#attempt-link"`, `id="attempt-title" tabindex="-1"`, `id="verification-title" tabindex="-1"`} {
				if !strings.Contains(html, want) {
					t.Fatal("missing", want)
				}
			}
			for _, private := range []string{"<script", "<form", "https:", b.Binding.Report.SnapshotID, b.Binding.Report.SHA256, b.Records.Outcome.Identity.NodeID, b.Records.Control.Scope.OwnerID, b.Records.Control.CollectedAt} {
				if strings.Contains(html, private) {
					t.Fatal("private fields or external activity")
				}
			}
		})
	}
}
