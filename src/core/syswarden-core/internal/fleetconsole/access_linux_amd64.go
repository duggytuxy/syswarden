package fleetconsole

import (
	"crypto/sha256"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// Principal identifies one named account in an explicitly enabled namespace.
// The trusted identity provider supplies stable issuer and subject references.
// Never derive these from a display name, email or authentication secret.
type Principal struct {
	Profile                     string
	IssuerSHA256, SubjectSHA256 [sha256.Size]byte
}

// SessionEvidence comes from the server's verified session and authenticator
// records. SessionSHA256 binds a non-secret session reference, never a cookie.
// CheckedAt is the last successful assurance and revocation check. Only a
// human interaction can advance LastInteraction. Background reads cannot.
type SessionEvidence struct {
	Principal                                    Principal
	SessionSHA256                                [sha256.Size]byte
	Role                                         string
	Policy                                       v5.RateReference
	IssuedAt, AuthenticatedAt                    time.Time
	LastInteraction, CheckedAt, ExpiresAt        time.Time
	Verified, Revoked                            bool
	Method                                       string
	UserVerified, PhishingResistant, DeviceBound bool
}

// ReadPolicy is the independently resolved decision for this exact overview
// read. Role selects one effective assignment for the named session. Revoke
// affected sessions on any role, factor, scope or policy change.
type ReadPolicy struct {
	Principal                             Principal
	SessionSHA256                         [sha256.Size]byte
	Role                                  string
	Grant                                 v5.FleetRateGrant
	Enabled, Revoked                      bool
	AllowPasswordTOTP, RequireDeviceBound bool
}

// Access contains only trusted server inputs. Resolve both records afresh
// for each request. Never accept them from a browser or expose them in HTML.
type Access struct {
	Session SessionEvidence
	Policy  ReadPolicy
}

func (s SessionEvidence) current(now time.Time) bool {
	// Compare absolute instants, including across provider clock boundaries.
	issued, auth := s.IssuedAt.UTC(), s.AuthenticatedAt.UTC()
	interaction, checked := s.LastInteraction.UTC(), s.CheckedAt.UTC()
	end := s.ExpiresAt.UTC()
	return s.Verified && !s.Revoked && issued.Year() >= 1970 && auth.Year() >= 1970 &&
		end.Year() <= 9999 && now.Before(end) && end.Sub(issued) <= 8*time.Hour &&
		!interaction.Before(issued) && !interaction.After(now) && now.Sub(interaction) < 15*time.Minute &&
		!checked.Before(issued) && !checked.After(now) && now.Sub(checked) < time.Minute &&
		!auth.After(checked) && now.Sub(auth) < 8*time.Hour
}

func (p ReadPolicy) permits(now time.Time, grant v5.FleetRateGrant) bool {
	// Match every field, including the three report pins, visibility of
	// breakdowns and measurement age. The v5 reader revalidates the actual
	// reports, selection and authorized view before returning any counts.
	expected := p.Grant
	expected.ReadAt, expected.ExpiresAt = expected.ReadAt.UTC(), expected.ExpiresAt.UTC()
	grant.ReadAt, grant.ExpiresAt = grant.ReadAt.UTC(), grant.ExpiresAt.UTC()
	if !p.Enabled || p.Revoked || grant != expected || !grant.ReadRates || !grant.ReadBreakdown ||
		grant.ReadAt != now || !now.Before(grant.ExpiresAt) || grant.ExpiresAt.Year() > 9999 ||
		grant.MaxMeasurementAge <= 0 || grant.MaxMeasurementAge > v5.MaxSnapshotLifetime {
		return false
	}
	for _, ref := range []v5.RateReference{
		grant.Scope, grant.Policy, grant.Selection, grant.Reporting, grant.Protection, grant.Conformity,
	} {
		if len(ref.Ref) == 0 || len(ref.Ref) > v5.MaxIdentifierBytes || len(ref.SHA256) != 2*sha256.Size {
			return false
		}
	}
	return true
}

// authorize selects a fixed display label only. The method is a verified
// provider-specific assurance mapping, never a generic MFA claim. A compatible
// YubiKey in FIDO2 mode is a security key, not another factor or an OTP mode.
func (a Access) authorize(now time.Time, grant v5.FleetRateGrant) (roleLabel string, ok bool) {
	now = now.UTC()
	s, p := a.Session, a.Policy
	if !p.permits(now, grant) || s.Policy != grant.Policy {
		return "", false
	}
	return s.readRole(now, p.Principal, p.SessionSHA256, p.Role, p.AllowPasswordTOTP, p.RequireDeviceBound)
}

// Each reader must authorize its own exact resource separately.
func (s SessionEvidence) readRole(now time.Time, principal Principal, session [sha256.Size]byte, role string, allowTOTP, requireDevice bool) (string, bool) {
	id := s.Principal
	var zero [sha256.Size]byte
	if (id.Profile != "oidc" && id.Profile != "standalone") ||
		id.IssuerSHA256 == zero || id.SubjectSHA256 == zero || s.SessionSHA256 == zero ||
		id != principal || s.SessionSHA256 != session || s.Role != role || !s.current(now) {
		return "", false
	}
	switch s.Method {
	case "password-totp":
		if s.Role != "read-only" || !allowTOTP || requireDevice ||
			s.UserVerified || s.PhishingResistant || s.DeviceBound {
			return "", false
		}
	case "passkey", "fido2-security-key":
		if !s.UserVerified || !s.PhishingResistant ||
			((requireDevice || s.Method == "fido2-security-key") && !s.DeviceBound) {
			return "", false
		}
	default:
		return "", false
	}
	if s.Role == "read-only" {
		return "Read-only", true
	}
	if now.Sub(s.AuthenticatedAt.UTC()) >= 5*time.Minute {
		return "", false
	}
	switch s.Role {
	case "admin":
		return "Administrator", true
	case "supervisor":
		return "Supervisor", true
	default:
		// Approval authority alone confers no monitoring permission.
		return "", false
	}
}

// Two trusted resolvers may use different local zones for the same
// instant. Compare every instant in UTC, including subsecond precision.
func (s SessionEvidence) utc() SessionEvidence {
	s.IssuedAt, s.AuthenticatedAt = s.IssuedAt.UTC(), s.AuthenticatedAt.UTC()
	s.LastInteraction, s.CheckedAt = s.LastInteraction.UTC(), s.CheckedAt.UTC()
	s.ExpiresAt = s.ExpiresAt.UTC()
	return s
}

// readUntil caps a displayed deadline with the absolute, idle, assurance
// and revocation limits of a session that already passed readRole.
func (s SessionEvidence) readUntil(end time.Time) time.Time {
	limits := []time.Time{s.ExpiresAt, s.LastInteraction.Add(15 * time.Minute), s.CheckedAt.Add(time.Minute),
		s.AuthenticatedAt.Add(8 * time.Hour)}
	if s.Role != "read-only" {
		limits = append(limits, s.AuthenticatedAt.Add(5*time.Minute))
	}
	for _, limit := range limits {
		if !limit.IsZero() && limit.Before(end) {
			end = limit.UTC()
		}
	}
	return end
}
