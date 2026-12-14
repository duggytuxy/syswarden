package response

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	v5 "syswarden-core/contracts/v5"
)

func playbookFixture(kind string, issuedAt int64) Plan {
	pin := func(label string) string { return fingerprint([]byte(label)) }
	p := Plan{
		Schema: PlanSchema, SignerID: "signer-1", TrustGeneration: 2,
		IssuedAt: issuedAt, ExpiresAt: issuedAt + 300,
		ActionID: "action-1", AttemptID: "attempt-1", InitiatorID: "initiator-1",
		Identity:           v5.NodeIdentity{ClusterID: "cluster-1", NodeID: "node-1", Epoch: "epoch-1"},
		Scope:              v5.ControlScope{ControlID: "control-1", TargetRef: "target-1", OwnerID: "claim-owner"},
		RegistryGeneration: 3, PolicyGeneration: 4, PolicySHA256: pin("policy"), CatalogSHA256: pin("catalog"),
		IncidentID: "incident-1", IncidentSHA256: pin("incident"), Kind: kind,
		OwnershipSHA256: pin("ownership"), PreconditionsSHA256: pin("preconditions"),
		BeforeSHA256: pin("before"), AfterSHA256: pin("after"), VerificationSHA256: pin("verification"), RollbackSHA256: pin("rollback"),
	}
	if kind == Quarantine {
		p.Artifact = Artifact{
			ObjectID: "file-1", OwnerID: "artifact-owner", BaselineSHA256: pin("baseline"), ContentSHA256: pin("modified"),
			MetadataSHA256: pin("metadata"), EvidenceSHA256: pin("evidence"), RecoveryRef: "recovery-1", RecoverySHA256: pin("modified"),
		}
	} else {
		p.Access = AccessChecks{
			SSHSHA256: pin("ssh"), ConsoleRecoverySHA256: pin("console"), HASHA256: pin("ha"),
			ExclusionsSHA256: pin("exclusions"), LocalExpirySHA256: pin("expiry"),
		}
		p.EffectExpiresAt = issuedAt + 900
		if kind == Block {
			p.Address = "192.0.2.7"
			p.EffectExpiresAt = issuedAt + 3600
		}
	}
	target, err := p.TargetDigest()
	if err != nil {
		panic(err)
	}
	p.Scope.TargetSHA256 = target
	return p
}

func signPlanFixture(t *testing.T, p Plan) (document, signature []byte, trust PlanTrust) {
	t.Helper()
	document, err := EncodePlan(p)
	if err != nil {
		t.Fatal(err)
	}
	key, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust = PlanTrust{
		Expected: p, PlanSHA256: fingerprint(document), Enabled: true, SignerID: p.SignerID,
		TrustGeneration: p.TrustGeneration, PublicKey: key, ValidFrom: p.IssuedAt, ValidUntil: p.ExpiresAt,
	}
	return document, ed25519.Sign(private, PlanSigningMessage(document)), trust
}

func TestPlaybookPreviewAndSigningVectors(t *testing.T) {
	// SHA-256 vectors calculated separately from the compact JSON and
	// length-delimited signing specification. Keys are ephemeral per test.
	for _, tc := range []struct{ kind, document, message string }{
		{Block, "f7ff494c9c78acd721abbe6ac50bda9a1376aef34356e4af48277e93094b3062",
			"882a0e1269a0a3a5f07eb25f9a9fbcfd2f15d839809deb9a9a109dd793a4347e"},
		{Isolate, "1ac284b00673d982b988c1ce0f1468b672aaf7eaa8f7e7c3975ee9f8613a3dd0",
			"343dd3f6563ed9edf02e2a42d11bfc972e37730d1ec6042d52f2c50d54578c58"},
		{Quarantine, "48bf3c1a1fb39392e8a5fb37fc53cd6552652925758544faca5ccd23dbd3cabe",
			"475c38d68283565ea8b1a6c6bb75db644ad0990560f7eccf41b8a27ebb6d8b9b"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			p := playbookFixture(tc.kind, 1700000000)
			review, err := PreviewPlan(p)
			if err != nil || review.Plan != p || review.PlanSHA256 != tc.document ||
				review.Change == "" || review.PreservedAccess == "" || !strings.Contains(review.Approval, "MFA") {
				t.Fatalf("incomplete or changed preview (%s): %v", review.PlanSHA256, err)
			}
			if tc.kind == Quarantine {
				if !strings.Contains(review.Rollback, "separate restore approval") || !strings.Contains(review.Rollback, "occupied destination") {
					t.Fatal("missing separate recovery safeguards")
				}
			} else if !strings.Contains(review.PreservedAccess, "SSH") || !strings.Contains(review.PreservedAccess, "HA") ||
				!strings.Contains(review.Rollback, "only this owner's exact claim") {
				t.Fatal("missing access or scope limits")
			}
			doc, sig, trust := signPlanFixture(t, p)
			if fingerprint(PlanSigningMessage(doc)) != tc.message {
				t.Fatal("changed signing bytes")
			}
			for _, now := range []int64{p.IssuedAt, p.ExpiresAt - 1} {
				if got, err := VerifyPlan(doc, sig, trust, now); err != nil || got != p {
					t.Fatalf("signed definition refused at %d: %v", now, err)
				}
			}
		})
	}
}

func rejectPlaybook(t *testing.T, doc, sig []byte, trust PlanTrust, now int64) {
	t.Helper()
	if p, err := VerifyPlan(doc, sig, trust, now); !errors.Is(err, ErrUntrustedPlan) || p != (Plan{}) {
		t.Fatalf("expected refusal with an empty plan, got %v", err)
	}
}

func TestPlaybookRequiresCurrentIndependentAuthority(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			p := playbookFixture(kind, 1700000000)
			doc, sig, trust := signPlanFixture(t, p)
			rejectPlaybook(t, doc, sig, trust, p.IssuedAt-1)
			rejectPlaybook(t, doc, sig, trust, p.ExpiresAt)
			rejectPlaybook(t, doc, nil, trust, p.IssuedAt)
			rejectPlaybook(t, doc, make([]byte, ed25519.SignatureSize), trust, p.IssuedAt)
			_, _, other := signPlanFixture(t, p)
			for name, change := range map[string]func(*PlanTrust){
				"disabled":         func(a *PlanTrust) { a.Enabled = false },
				"revoked":          func(a *PlanTrust) { a.Revoked = true },
				"wrong-key":        func(a *PlanTrust) { a.PublicKey = other.PublicKey },
				"missing-key":      func(a *PlanTrust) { a.PublicKey = nil },
				"signer":           func(a *PlanTrust) { a.SignerID = "other" },
				"generation":       func(a *PlanTrust) { a.TrustGeneration++ },
				"late-key":         func(a *PlanTrust) { a.ValidFrom++ },
				"short-key-window": func(a *PlanTrust) { a.ValidUntil-- },
				"digest-pin":       func(a *PlanTrust) { a.PlanSHA256 = p.BeforeSHA256 },
				"missing-pin":      func(a *PlanTrust) { a.PlanSHA256 = "" },
			} {
				t.Run(name, func(t *testing.T) {
					changed := trust
					change(&changed)
					rejectPlaybook(t, doc, sig, changed, p.IssuedAt+10)
				})
			}
		})
	}
}

func TestPlaybookRejectsSignedSubstitution(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			p := playbookFixture(kind, 1700000000)
			for name, change := range map[string]func(*Plan){
				"owner":             func(a *Plan) { a.Scope.OwnerID = "other" },
				"target":            func(a *Plan) { a.Scope.TargetRef = "other" },
				"node":              func(a *Plan) { a.Identity.NodeID = "other" },
				"epoch":             func(a *Plan) { a.Identity.Epoch = "other" },
				"incident":          func(a *Plan) { a.IncidentID = "other" },
				"incident-revision": func(a *Plan) { a.IncidentSHA256 = p.AfterSHA256 },
				"attempt":           func(a *Plan) { a.AttemptID = "other" },
				"initiator":         func(a *Plan) { a.InitiatorID = "other" },
				"policy":            func(a *Plan) { a.PolicyGeneration++ },
				"registry":          func(a *Plan) { a.RegistryGeneration++ },
				"catalog":           func(a *Plan) { a.CatalogSHA256 = p.AfterSHA256 },
				"ownership":         func(a *Plan) { a.OwnershipSHA256 = p.AfterSHA256 },
				"rollback":          func(a *Plan) { a.RollbackSHA256 = p.AfterSHA256 },
				"replacement": func(a *Plan) {
					switch kind {
					case Block:
						a.Address = "2001:db8::7"
					case Isolate:
						a.Access.HASHA256 = p.AfterSHA256
					case Quarantine:
						a.Artifact.ObjectID = "replacement"
					}
				},
			} {
				t.Run(name, func(t *testing.T) {
					altered := p
					change(&altered)
					target, err := altered.TargetDigest()
					if err != nil {
						t.Fatal(err)
					}
					altered.Scope.TargetSHA256 = target
					doc, sig, trust := signPlanFixture(t, altered)
					// Even a new signature and matching digest cannot amend
					// the independently resolved incident or target.
					trust.Expected = p
					rejectPlaybook(t, doc, sig, trust, p.IssuedAt)
				})
			}
		})
	}
}

func TestPlaybookRejectsNoncanonicalSignedBytes(t *testing.T) {
	key, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			p := playbookFixture(kind, 1700000000)
			doc, _, trust := signPlanFixture(t, p)
			trust.PublicKey = key
			rejectPlaybook(t, doc, ed25519.Sign(private, doc), trust, p.IssuedAt)
			for _, bad := range [][]byte{
				append(bytes.Clone(doc), '\n'),
				append(bytes.Clone(doc), '{'),
				bytes.Replace(doc, []byte("{"), []byte("{\"script\":\"invalid\","), 1),
				bytes.Replace(doc, []byte("{"), []byte("{\"signer_id\":\"signer-1\","), 1),
				bytes.Replace(doc, []byte("\"1700000000\""), []byte("1700000000"), 1),
			} {
				trust.PlanSHA256 = fingerprint(bad)
				rejectPlaybook(t, bad, ed25519.Sign(private, PlanSigningMessage(bad)), trust, p.IssuedAt)
			}
			for _, bad := range [][]byte{nil, make([]byte, MaxPlanBytes+1)} {
				if PlanSigningMessage(bad) != nil {
					t.Fatal("unbounded signing input")
				}
				rejectPlaybook(t, bad, ed25519.Sign(private, nil), trust, p.IssuedAt)
			}
		})
	}
}

func rejectPreview(t *testing.T, p Plan) {
	t.Helper()
	if got, err := PreviewPlan(p); !errors.Is(err, ErrInvalidPlan) || got != (Preview{}) {
		t.Fatalf("invalid %s preview accepted", p.Kind)
	}
}

func TestPlaybookClosedDefinitions(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			p := playbookFixture(kind, 1700000000)
			for name, change := range map[string]func(*Plan){
				"unknown":           func(a *Plan) { a.Kind = "other" },
				"schema":            func(a *Plan) { a.Schema += "2" },
				"empty-window":      func(a *Plan) { a.ExpiresAt = a.IssuedAt },
				"generation":        func(a *Plan) { a.PolicyGeneration = 0 },
				"oversized":         func(a *Plan) { a.IncidentID = strings.Repeat("x", v5.MaxIdentifierBytes+1) },
				"bad-action":        func(a *Plan) { a.ActionID = "invalid action" },
				"missing-owner":     func(a *Plan) { a.Scope.OwnerID = "" },
				"target-digest":     func(a *Plan) { a.Scope.TargetSHA256 = p.BeforeSHA256 },
				"missing-ownership": func(a *Plan) { a.OwnershipSHA256 = "" },
				"placeholder":       func(a *Plan) { a.RollbackSHA256 = strings.Repeat("0", 64) },
				"noncanonical-pin":  func(a *Plan) { a.VerificationSHA256 = strings.Repeat("A", 64) },
				"no-change":         func(a *Plan) { a.AfterSHA256 = p.BeforeSHA256 },
			} {
				t.Run(name, func(t *testing.T) {
					changed := p
					change(&changed)
					rejectPreview(t, changed)
				})
			}
		})
	}
}

func TestPlaybookNetworkBounds(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		p := playbookFixture(kind, 1700000000)
		for _, change := range []func(*Plan){
			func(a *Plan) { a.EffectExpiresAt++ },
			func(a *Plan) { a.EffectExpiresAt = a.ExpiresAt - 1 },
			func(a *Plan) { a.Access.SSHSHA256 = "" },
			func(a *Plan) { a.Access.ConsoleRecoverySHA256 = "" },
			func(a *Plan) { a.Access.HASHA256 = "" },
			func(a *Plan) { a.Access.ExclusionsSHA256 = "" },
			func(a *Plan) { a.Access.LocalExpirySHA256 = "" },
			func(a *Plan) { a.Artifact.ObjectID = "extra" },
		} {
			changed := p
			change(&changed)
			rejectPreview(t, changed)
		}
	}
	p := playbookFixture(Isolate, 1700000000)
	p.Address = "192.0.2.8"
	if _, err := p.TargetDigest(); err == nil {
		t.Fatal("address accepted for isolation")
	}
	p = playbookFixture(Block, 1700000000)
	for _, bad := range []string{"", "192.0.2.0/24", "192.0.2.7,192.0.2.8", "::ffff:192.0.2.7", "::", "127.0.0.1",
		"2001:db8::7%eth0", "2001:0db8::7", "ff02::1", "192.0.2.7 drop", "example.invalid"} {
		p.Address = bad
		if _, err := p.TargetDigest(); err == nil {
			t.Fatalf("invalid address accepted: %q", bad)
		}
	}
}

func TestPlaybookQuarantineRequiresModifiedObjectAndCopy(t *testing.T) {
	p := playbookFixture(Quarantine, 1700000000)
	for _, change := range []func(*Artifact){
		func(a *Artifact) { a.ObjectID = "" },
		func(a *Artifact) { a.OwnerID = "" },
		func(a *Artifact) { a.BaselineSHA256 = a.ContentSHA256 },
		func(a *Artifact) { a.MetadataSHA256 = "" },
		func(a *Artifact) { a.EvidenceSHA256 = "" },
		func(a *Artifact) { a.RecoveryRef = a.ObjectID },
		func(a *Artifact) { a.RecoverySHA256 = a.BaselineSHA256 },
	} {
		changed := p
		change(&changed.Artifact)
		if _, err := changed.TargetDigest(); err == nil {
			t.Fatal("incomplete quarantine target accepted")
		}
	}
	p.EffectExpiresAt = p.ExpiresAt
	rejectPreview(t, p)
}
