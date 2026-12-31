package response

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"

	v5 "syswarden-core/contracts/v5"
)

const (
	PlanSchema = "syswarden.response-playbook.v1"
	Block      = "temporary_network_block"
	Isolate    = "temporary_outbound_isolation"
	Quarantine = "artifact_quarantine"

	MaxPlanBytes = 8192
	planDomain   = "syswarden/response-playbook/v1\x00"
	maxPlanTime  = 253402300799 // Last Unix second in year 9999.
)

var (
	ErrInvalidPlan   = errors.New("invalid response playbook")
	ErrUntrustedPlan = errors.New("response playbook does not match current trust")
)

// AccessChecks pins the required positive network checks. The independent
// resolver must reject a failed or missing check before supplying trust.
type AccessChecks struct {
	SSHSHA256             string `json:"ssh_sha256"`
	ConsoleRecoverySHA256 string `json:"console_recovery_sha256"`
	HASHA256              string `json:"ha_sha256"`
	ExclusionsSHA256      string `json:"exclusions_sha256"`
	LocalExpirySHA256     string `json:"local_expiry_sha256"`
}

// Artifact pins one modified object and a separate byte-for-byte recovery
// copy. The object's owner can differ from the owner of the response claim.
type Artifact struct {
	ObjectID       string `json:"object_id"`
	OwnerID        string `json:"owner_id"`
	BaselineSHA256 string `json:"baseline_sha256"`
	ContentSHA256  string `json:"content_sha256"`
	MetadataSHA256 string `json:"metadata_sha256"`
	EvidenceSHA256 string `json:"evidence_sha256"`
	RecoveryRef    string `json:"recovery_ref"`
	RecoverySHA256 string `json:"recovery_sha256"`
}

// Plan is one closed, signed definition for one attempt. Network deadlines
// are absolute Unix seconds so review and retries cannot extend the effect.
// Inapplicable members have explicit zero values and must stay empty.
type Plan struct {
	Schema              string          `json:"schema"`
	SignerID            string          `json:"signer_id"`
	TrustGeneration     uint64          `json:"trust_generation,string"`
	IssuedAt            int64           `json:"issued_at,string"`
	ExpiresAt           int64           `json:"expires_at,string"`
	ActionID            string          `json:"action_id"`
	AttemptID           string          `json:"attempt_id"`
	InitiatorID         string          `json:"initiator_id"`
	Identity            v5.NodeIdentity `json:"identity"`
	Scope               v5.ControlScope `json:"scope"`
	RegistryGeneration  uint64          `json:"registry_generation,string"`
	PolicyGeneration    uint64          `json:"policy_generation,string"`
	PolicySHA256        string          `json:"policy_sha256"`
	CatalogSHA256       string          `json:"catalog_sha256"`
	IncidentID          string          `json:"incident_id"`
	IncidentSHA256      string          `json:"incident_sha256"`
	Kind                string          `json:"kind"`
	Address             string          `json:"address"`
	EffectExpiresAt     int64           `json:"effect_expires_at,string"`
	Access              AccessChecks    `json:"access"`
	Artifact            Artifact        `json:"artifact"`
	OwnershipSHA256     string          `json:"ownership_sha256"`
	PreconditionsSHA256 string          `json:"preconditions_sha256"`
	BeforeSHA256        string          `json:"before_sha256"`
	AfterSHA256         string          `json:"after_sha256"`
	VerificationSHA256  string          `json:"verification_sha256"`
	RollbackSHA256      string          `json:"rollback_sha256"`
}

func validPlanIDs(ids ...string) bool {
	for _, id := range ids {
		if !principal.MatchString(id) {
			return false
		}
	}
	return true
}

func validPlanHashes(hashes ...string) bool {
	for _, h := range hashes {
		if !nonzeroPin(h) {
			return false
		}
	}
	return true
}

func (a Artifact) valid() bool {
	return validPlanIDs(a.ObjectID, a.OwnerID, a.RecoveryRef) && a.ObjectID != a.RecoveryRef &&
		validPlanHashes(a.BaselineSHA256, a.ContentSHA256, a.MetadataSHA256, a.EvidenceSHA256) &&
		a.BaselineSHA256 != a.ContentSHA256 && a.RecoverySHA256 == a.ContentSHA256
}

func exactAddress(s string) bool {
	if len(s) > 39 {
		return false
	}
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.IsGlobalUnicast() && !addr.Is4In6() && addr.Zone() == "" && addr.String() == s
}

// TargetDigest computes the exact target definition for Scope.TargetSHA256.
// Control identity and ownership are part of the target. Expiry, checks and
// expected effects are properties of the attempt and remain in the full plan.
func (p Plan) TargetDigest() (string, error) {
	s := p.Scope
	if p.Identity.Validate() != nil || !validPlanIDs(s.ControlID, s.TargetRef, s.OwnerID) {
		return "", ErrInvalidPlan
	}
	switch p.Kind {
	case Block:
		if !exactAddress(p.Address) || p.Artifact != (Artifact{}) {
			return "", ErrInvalidPlan
		}
	case Isolate:
		if p.Address != "" || p.Artifact != (Artifact{}) {
			return "", ErrInvalidPlan
		}
	case Quarantine:
		if p.Address != "" || !p.Artifact.valid() {
			return "", ErrInvalidPlan
		}
	default:
		return "", ErrInvalidPlan
	}
	target := struct {
		Schema    string          `json:"schema"`
		Identity  v5.NodeIdentity `json:"identity"`
		ControlID string          `json:"control_id"`
		TargetRef string          `json:"target_ref"`
		OwnerID   string          `json:"owner_id"`
		Kind      string          `json:"kind"`
		Address   string          `json:"address"`
		Artifact  Artifact        `json:"artifact"`
	}{"syswarden.response-target.v1", p.Identity, s.ControlID, s.TargetRef, s.OwnerID, p.Kind, p.Address, p.Artifact}
	data, err := json.Marshal(target)
	if err != nil {
		return "", ErrInvalidPlan
	}
	return fingerprint(data), nil
}

func (p Plan) validLifetime() bool {
	if p.IssuedAt <= 0 || p.ExpiresAt <= p.IssuedAt || p.ExpiresAt > maxPlanTime {
		return false
	}
	if p.Kind == Quarantine {
		return p.EffectExpiresAt == 0 && p.Access == (AccessChecks{})
	}
	limit := int64(60 * 60)
	if p.Kind == Isolate {
		limit = 15 * 60
	}
	a := p.Access
	return p.ExpiresAt <= p.EffectExpiresAt && p.EffectExpiresAt <= maxPlanTime &&
		p.EffectExpiresAt-p.IssuedAt <= limit &&
		validPlanHashes(a.SSHSHA256, a.ConsoleRecoverySHA256, a.HASHA256, a.ExclusionsSHA256, a.LocalExpirySHA256)
}

// EncodePlan returns compact, ordered JSON for one valid definition. Structural
// checks establish neither current trust nor permission to execute.
func EncodePlan(p Plan) ([]byte, error) {
	target, err := p.TargetDigest()
	if err != nil || p.Schema != PlanSchema || p.Scope.Validate() != nil || p.Scope.TargetSHA256 != target ||
		!validPlanIDs(p.SignerID, p.InitiatorID, p.ActionID, p.AttemptID, p.IncidentID) ||
		p.RegistryGeneration == 0 || p.PolicyGeneration == 0 || p.TrustGeneration == 0 ||
		!validPlanHashes(p.PolicySHA256, p.CatalogSHA256, p.IncidentSHA256, p.OwnershipSHA256,
			p.PreconditionsSHA256, p.BeforeSHA256, p.AfterSHA256, p.VerificationSHA256, p.RollbackSHA256) ||
		p.BeforeSHA256 == p.AfterSHA256 || !p.validLifetime() {
		return nil, ErrInvalidPlan
	}
	data, err := json.Marshal(p)
	if err != nil || len(data) > MaxPlanBytes {
		return nil, ErrInvalidPlan
	}
	return data, nil
}

// Preview describes the exact proposal and the fixed rules for its kind.
// Neither preview generation nor a playbook signature grants approval.
type Preview struct {
	Plan            Plan
	PlanSHA256      string
	Change          string
	PreservedAccess string
	Approval        string
	Rollback        string
}

// Current admission needs a separate record for each safeguard. Leave
// canonical encoding and historical replay unchanged so that an earlier
// decision can still be investigated under the original signed bytes.
func (p Plan) separateSafeguards() bool {
	a := p.Access
	pins := []string{a.SSHSHA256, a.ConsoleRecoverySHA256, a.HASHA256, a.ExclusionsSHA256, a.LocalExpirySHA256}
	if p.Kind == Quarantine {
		// The recovery copy intentionally matches the modified content.
		f := p.Artifact
		pins = []string{f.BaselineSHA256, f.ContentSHA256, f.MetadataSHA256, f.EvidenceSHA256}
	}
	for i, pin := range pins {
		if slices.Contains(pins[:i], pin) {
			return false
		}
	}
	// A state, owner or incident record cannot also specify how to
	// verify or undo the change. Review those procedures independently.
	pins = append(pins, p.PolicySHA256, p.CatalogSHA256, p.IncidentSHA256, p.Scope.TargetSHA256,
		p.OwnershipSHA256, p.PreconditionsSHA256, p.BeforeSHA256, p.AfterSHA256)
	return p.VerificationSHA256 != p.RollbackSHA256 &&
		!slices.Contains(pins, p.VerificationSHA256) && !slices.Contains(pins, p.RollbackSHA256)
}

// PreviewPlan validates a draft and describes the review requirements.
func PreviewPlan(p Plan) (Preview, error) {
	data, err := EncodePlan(p)
	if err != nil {
		return Preview{}, err
	}
	if !p.separateSafeguards() {
		return Preview{}, ErrInvalidPlan
	}
	review := Preview{
		Plan: p, PlanSHA256: fingerprint(data),
		Approval:        "Require an approver distinct from initiator and executor, fresh MFA at approval and execution, and a start within five minutes of approval.",
		PreservedAccess: "Retain SSH, console recovery and HA. Check exclusions and verify local expiry.",
		Rollback:        "Remove only this owner's exact claim by the fixed deadline. Verify access and unrelated protections.",
	}
	switch p.Kind {
	case Block:
		review.Change = "Block the single specified address on this node."
	case Isolate:
		review.Change = "Temporarily isolate outbound traffic on this node."
	case Quarantine:
		review.Change = "Quarantine only the identified modified artifact. Preserve evidence and original metadata."
		review.PreservedAccess = "Leave network access unchanged and retain the independent recovery copy."
		review.Rollback = "Require separate restore approval. Recheck identity, evidence and ownership. Refuse an occupied destination."
	}
	return review, nil
}

// PlanTrust comes from independent current signer policy and local resolution
// of one exact attempt, including the incident, target, evidence and recovery.
// Never build Expected or the digest pin from a document under review.
type PlanTrust struct {
	Expected              Plan
	PlanSHA256            string
	Enabled               bool
	Revoked               bool
	SignerID              string
	TrustGeneration       uint64
	PublicKey             ed25519.PublicKey
	ValidFrom, ValidUntil int64
}

// PlanSigningMessage frames EncodePlan output for a dedicated Ed25519 signer.
// This helper does not manage keys. Out-of-bounds inputs return nil.
func PlanSigningMessage(document []byte) []byte {
	if len(document) == 0 || len(document) > MaxPlanBytes {
		return nil
	}
	digest := sha256.Sum256(document)
	msg := binary.BigEndian.AppendUint64([]byte(planDomain), uint64(len(document)))
	msg = append(msg, document...)
	return append(msg, digest[:]...)
}

// VerifyPlan compares exact bytes against a separately resolved plan. This
// avoids decoding any attacker-selected JSON. The signer and plan windows
// are half-open. Callers must supply fresh trust and trusted Unix seconds.
func VerifyPlan(document, signature []byte, trust PlanTrust, now int64) (Plan, error) {
	p := trust.Expected
	if len(document) == 0 || len(document) > MaxPlanBytes || len(signature) != ed25519.SignatureSize ||
		!trust.Enabled || trust.Revoked || !acceptedKey(trust.PublicKey) ||
		p.SignerID != trust.SignerID || p.TrustGeneration != trust.TrustGeneration ||
		trust.ValidFrom <= 0 || p.IssuedAt < trust.ValidFrom || p.ExpiresAt > trust.ValidUntil ||
		trust.ValidUntil > maxPlanTime || now < p.IssuedAt || now >= p.ExpiresAt {
		return Plan{}, ErrUntrustedPlan
	}
	canonical, err := EncodePlan(p)
	if err != nil || !bytes.Equal(document, canonical) || fingerprint(canonical) != trust.PlanSHA256 ||
		!ed25519.Verify(trust.PublicKey, PlanSigningMessage(canonical), signature) {
		return Plan{}, ErrUntrustedPlan
	}
	return p, nil
}
