package fleetconsole

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
)

func TestBlockReadAuthorizesBeforeFetchingAndAfterRendering(t *testing.T) {
	records, access, now := blockPageFixture(t)
	for _, phase := range []string{"valid", "revoked", "missing-pin", "identity", "address", "age", "plan", "policy", "observer", "canceled", "lookup-error", "changed-record", "expired", "rollback", "role-change", "other-principal", "post-render", "stale"} {
		t.Run(phase, func(t *testing.T) {
			calls, reads := 0, 0
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			current := func() (BlockAccess, time.Time, error) {
				calls++
				a, at := access, now
				switch phase {
				case "revoked":
					a.Session.Revoked = true
				case "missing-pin":
					a.Grant.Selection.Pins.Control = [32]byte{}
				case "address":
					a.Grant.Selection.Address = "192.0.2.3/24"
				case "identity":
					a.Grant.Selection.Attempt.ExpectedIdentity = v5.NodeIdentity{}
				case "age":
					a.Grant.Selection.MaxAge = 0
				case "plan":
					a.Grant.Selection.Attempt.PlanSHA256 = ""
				case "policy":
					a.Grant.Selection.PolicySHA256 = ""
				case "observer":
					a.Grant.Selection.ObserverID = ""
				case "expired":
					if calls > 1 {
						at = a.Grant.ValidUntil
					}
				case "rollback":
					if calls > 1 {
						at = now.Add(-time.Nanosecond)
					}
				case "role-change":
					if calls > 1 {
						a.Session.Role = "admin"
						a.Grant.Role = "admin"
					}
				case "other-principal":
					if calls > 1 {
						a.Session.Principal.SubjectSHA256[0] ^= 1
						a.Grant.Principal = a.Session.Principal
					}
				case "post-render":
					if calls == 3 {
						cancel()
					}
				case "stale":
					a.Grant.Selection.MaxAge = 8 * time.Second
					if calls > 1 {
						at = now.Add(time.Second)
					}
				}
				return a, at, nil
			}
			page, err := ReadBlockPage(ctx, current, func(bound context.Context, pins v5.BlockPins) (v5.BlockRecords, error) {
				reads++
				if bound != ctx || pins != access.Grant.Selection.Pins {
					t.Fatal("unapproved lookup")
				}
				copy := records
				switch phase {
				case "canceled":
					cancel()
				case "lookup-error":
					return copy, errors.New("private backend error")
				case "changed-record":
					copy.Control.ObserverID = "other"
				}
				return copy, nil
			})
			if phase == "valid" {
				if err != nil || calls != 3 || reads != 1 || !bytes.Contains(page, []byte("Review ends by <time>2026-01-01T00:00:45Z")) {
					t.Fatal(calls, reads, err)
				}
				return
			}
			if err != alertview.ErrUnavailable || page != nil {
				t.Fatal("private result escaped", err)
			}
			switch phase {
			case "revoked", "missing-pin", "identity", "address", "age", "plan", "policy", "observer":
				if reads != 0 {
					t.Fatal("looked up a denied selection")
				}
			}
		})
	}
}

func TestBlockPageShowsEarliestReviewLimit(t *testing.T) {
	r, access, now := blockPageFixture(t)
	for _, limit := range []string{"session", "interaction", "freshness", "privileged", "observation"} {
		a := access
		end := now.Add(4 * time.Second)
		switch limit {
		case "session":
			a.Session.ExpiresAt = end
		case "interaction":
			a.Session.LastInteraction = end.Add(-15 * time.Minute)
		case "freshness":
			a.Session.CheckedAt = end.Add(-time.Minute)
		case "privileged":
			a.Session.AuthenticatedAt = end.Add(-5 * time.Minute)
		case "observation":
			a.Grant.Selection.MaxAge = 11 * time.Second
		}
		page, err := RenderBlock(r, func() (BlockAccess, time.Time, error) { return a, now, nil })
		if err != nil || !bytes.Contains(page, []byte("Review ends by <time>"+end.Format(time.RFC3339)+"</time>")) {
			t.Fatal(limit, err)
		}
	}
}
