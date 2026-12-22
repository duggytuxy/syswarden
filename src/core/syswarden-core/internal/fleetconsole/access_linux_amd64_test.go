package fleetconsole

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func overviewFixture() (time.Time, v5.FleetRateGrant, Access) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	ref := func(name string) v5.RateReference {
		pin := sha256.Sum256([]byte(name))
		return v5.RateReference{Ref: name, SHA256: hex.EncodeToString(pin[:])}
	}
	grant := v5.FleetRateGrant{
		Scope: ref("scope"), Policy: ref("policy"), Selection: ref("selection"),
		Reporting: ref("reporting"), Protection: ref("protection"), Conformity: ref("conformity"),
		ReadRates: true, ReadBreakdown: true, ReadAt: now, ExpiresAt: now.Add(time.Second),
		MaxMeasurementAge: time.Minute,
	}
	principal := Principal{Profile: "oidc",
		IssuerSHA256:  sha256.Sum256([]byte("synthetic issuer")),
		SubjectSHA256: sha256.Sum256([]byte("synthetic subject"))}
	id := sha256.Sum256([]byte("synthetic session reference"))
	return now, grant, Access{
		Session: SessionEvidence{
			Principal: principal, SessionSHA256: id, Role: "supervisor", Policy: grant.Policy,
			IssuedAt: now.Add(-time.Hour), LastInteraction: now.Add(-time.Minute), CheckedAt: now,
			ExpiresAt: now.Add(time.Hour), AuthenticatedAt: now.Add(-time.Minute),
			Verified: true, Method: "passkey", UserVerified: true, PhishingResistant: true,
		},
		Policy: ReadPolicy{Principal: principal, SessionSHA256: id, Role: "supervisor", Grant: grant, Enabled: true},
	}
}

func TestFleetConsoleOverviewAssurance(t *testing.T) {
	for _, profile := range []string{"oidc", "standalone"} {
		for _, role := range []string{"admin", "supervisor", "read-only", "approver", "viewer", "admin,approver"} {
			t.Run(profile+"/"+role, func(t *testing.T) {
				now, grant, a := overviewFixture()
				a.Session.Principal.Profile, a.Policy.Principal.Profile = profile, profile
				a.Session.Role, a.Policy.Role = role, role
				want := map[string]string{"admin": "Administrator", "supervisor": "Supervisor", "read-only": "Read-only"}[role]
				check := func(expected string) {
					t.Helper()
					if label, ok := a.authorize(now, grant); ok != (expected != "") || label != expected {
						t.Fatalf("unexpected %s decision for %s", a.Session.Method, role)
					}
				}
				check(want)
				a.Policy.RequireDeviceBound = true
				check("")
				a.Session.DeviceBound = true
				check(want)
				a.Session.Method = "fido2-security-key"
				check(want)
				a.Policy.RequireDeviceBound = false
				a.Session.DeviceBound = false
				check("")
				a.Session.UserVerified, a.Session.PhishingResistant = false, false
				a.Session.Method = "password-totp"
				check("")
				a.Policy.AllowPasswordTOTP = true
				if role == "read-only" {
					check("Read-only")
				} else {
					check("")
				}
				a.Policy.RequireDeviceBound = true
				check("")
			})
		}
	}
}

func TestFleetConsoleOverviewSession(t *testing.T) {
	now, grant, good := overviewFixture()
	if _, ok := (Access{}).authorize(now, grant); ok {
		t.Fatal("empty access supplied authority")
	}
	for name, edit := range map[string]func(*Access){
		"issuer":          func(a *Access) { a.Session.Principal.IssuerSHA256[0] ^= 1 },
		"subject":         func(a *Access) { a.Policy.Principal.SubjectSHA256[0] ^= 1 },
		"namespace":       func(a *Access) { a.Session.Principal.Profile = "standalone" },
		"unknown profile": func(a *Access) { a.Session.Principal.Profile, a.Policy.Principal.Profile = "local", "local" },
		"missing issuer": func(a *Access) {
			a.Session.Principal.IssuerSHA256 = [sha256.Size]byte{}
			a.Policy.Principal = a.Session.Principal
		},
		"missing subject": func(a *Access) {
			a.Session.Principal.SubjectSHA256 = [sha256.Size]byte{}
			a.Policy.Principal = a.Session.Principal
		},
		"session": func(a *Access) { a.Policy.SessionSHA256[0] ^= 1 },
		"missing session": func(a *Access) {
			a.Policy.SessionSHA256, a.Session.SessionSHA256 = [sha256.Size]byte{}, [sha256.Size]byte{}
		},
		"reassigned role":    func(a *Access) { a.Policy.Role = "admin" },
		"revised policy":     func(a *Access) { a.Session.Policy.SHA256 = grant.Scope.SHA256 },
		"disabled":           func(a *Access) { a.Policy.Enabled = false },
		"session revoked":    func(a *Access) { a.Session.Revoked = true },
		"scope revoked":      func(a *Access) { a.Policy.Revoked = true },
		"unverified":         func(a *Access) { a.Session.Verified = false },
		"activation only":    func(a *Access) { a.Session.UserVerified = false },
		"unmapped assurance": func(a *Access) { a.Session.PhishingResistant = false },
		"generic MFA":        func(a *Access) { a.Session.Method = "mfa" },
		"legacy OTP":         func(a *Access) { a.Session.Method = "yubico-otp" },
		"recovery":           func(a *Access) { a.Session.Method = "recovery-code" },
		"expired":            func(a *Access) { a.Session.ExpiresAt = now },
		"overlong":           func(a *Access) { a.Session.ExpiresAt = a.Session.IssuedAt.Add(8*time.Hour + time.Nanosecond) },
		"idle":               func(a *Access) { a.Session.LastInteraction = now.Add(-15 * time.Minute) },
		"before issue":       func(a *Access) { a.Session.LastInteraction = a.Session.IssuedAt.Add(-time.Nanosecond) },
		"future interaction": func(a *Access) { a.Session.LastInteraction = now.Add(time.Nanosecond) },
		"future check":       func(a *Access) { a.Session.CheckedAt = now.Add(time.Nanosecond) },
		"no current check":   func(a *Access) { a.Session.CheckedAt = time.Time{} },
		"late check":         func(a *Access) { a.Session.CheckedAt = now.Add(-time.Minute) },
		"unchecked step up":  func(a *Access) { a.Session.AuthenticatedAt = now.Add(time.Nanosecond) },
		"expired step up":    func(a *Access) { a.Session.AuthenticatedAt = now.Add(-5 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			a := good
			edit(&a)
			if label, ok := a.authorize(now, grant); ok || label != "" {
				t.Fatal("invalid session yielded a role")
			}
		})
	}
	good.Session.LastInteraction = now.Add(-15*time.Minute + time.Nanosecond)
	good.Session.CheckedAt = now.Add(-time.Minute + time.Nanosecond)
	good.Session.AuthenticatedAt = now.Add(-5*time.Minute + time.Nanosecond)
	good.Session.ExpiresAt = good.Session.IssuedAt.Add(8 * time.Hour)
	before := good
	if label, ok := good.authorize(now, grant); !ok || label != "Supervisor" || good != before {
		t.Fatal("valid read refused or background check renewed the session")
	}
}

func TestFleetConsoleOverviewGrant(t *testing.T) {
	now, grant, a := overviewFixture()
	for name, edit := range map[string]func(*v5.FleetRateGrant){
		"scope":           func(g *v5.FleetRateGrant) { g.Scope.Ref = "another" },
		"policy":          func(g *v5.FleetRateGrant) { g.Policy.SHA256 = grant.Selection.SHA256 },
		"selection":       func(g *v5.FleetRateGrant) { g.Selection.Ref = "another" },
		"report":          func(g *v5.FleetRateGrant) { g.Reporting.Ref = "another" },
		"protection":      func(g *v5.FleetRateGrant) { g.Protection.SHA256 = grant.Conformity.SHA256 },
		"conformity":      func(g *v5.FleetRateGrant) { g.Conformity.Ref = "another" },
		"measurement age": func(g *v5.FleetRateGrant) { g.MaxMeasurementAge++ },
		"longer grant":    func(g *v5.FleetRateGrant) { g.ExpiresAt = g.ExpiresAt.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := grant
			edit(&changed)
			if label, ok := a.authorize(now, changed); ok || label != "" {
				t.Fatal("different grant yielded a role")
			}
		})
	}
	for name, edit := range map[string]func(*v5.FleetRateGrant){
		"no scope":      func(g *v5.FleetRateGrant) { g.Scope = v5.RateReference{} },
		"no selection":  func(g *v5.FleetRateGrant) { g.Selection = v5.RateReference{} },
		"no rates":      func(g *v5.FleetRateGrant) { g.ReadRates = false },
		"no breakdown":  func(g *v5.FleetRateGrant) { g.ReadBreakdown = false },
		"wrong instant": func(g *v5.FleetRateGrant) { g.ReadAt = now.Add(-time.Nanosecond) },
		"expired":       func(g *v5.FleetRateGrant) { g.ExpiresAt = now },
		"unbounded":     func(g *v5.FleetRateGrant) { g.MaxMeasurementAge = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := a
			edit(&changed.Policy.Grant)
			if label, ok := changed.authorize(now, changed.Policy.Grant); ok || label != "" {
				t.Fatal("invalid grant yielded a role")
			}
		})
	}
}
