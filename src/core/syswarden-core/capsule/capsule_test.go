package capsule_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
)

// These deterministic keys exist only for the synthetic component vector.
func key(tag byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize))
}

func public(tag byte) ed25519.PublicKey {
	return key(tag).Public().(ed25519.PublicKey)
}

func digest(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

func projection() capsule.Evidence {
	pin := func(label string) string { return digest([]byte(label)) }
	return capsule.Evidence{
		Identity:   v5.NodeIdentity{ClusterID: "test-cluster", NodeID: "test-node", Epoch: "one"},
		Scope:      v5.ControlScope{ControlID: "claim", TargetRef: "private-target", TargetSHA256: pin("target"), OwnerID: "test-owner"},
		IncidentID: "test-incident", ActionID: "test-action", AttemptID: "test-attempt",
		IncidentSHA256: pin("timeline"), InputSHA256: pin("journal-head"),
		PolicySHA256: pin("policy"), CatalogSHA256: pin("catalog"),
		PlanSHA256: pin("plan"), ApprovalSHA256: pin("approval"), RollbackSHA256: pin("compensation"),
		BeforeSHA256: pin("before"), AfterSHA256: pin("after"), State: "verified",
		ExpiresAt: 140, EffectExpiresAt: 160,
		Observation:    capsule.Observation{Status: capsule.Present, StateSHA256: pin("after"), EvidenceSHA256: pin("observation")},
		RollbackResult: capsule.Observation{Status: capsule.NotApplicable},
	}
}

func snapshot(e capsule.Evidence) capsule.Snapshot {
	return capsule.Snapshot{Identity: e.Identity, Scope: e.Scope, Signer: public(2), Generation: 1,
		NotBefore: 100, NotAfter: 200, AsOf: 110, FreshUntil: 190, Status: capsule.Active}
}

// Simulate independent provisioning of the root public key and snapshot pin.
func provision(t *testing.T, s capsule.Snapshot) capsule.Trust {
	t.Helper()
	msg, err := capsule.SnapshotSigningMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	return capsule.Trust{Root: public(1), SnapshotSHA256: digest(msg),
		Snapshot: s, Signature: ed25519.Sign(key(1), msg)}
}

func sign(t *testing.T, e capsule.Evidence, trust capsule.Trust) []byte {
	t.Helper()
	data, err := capsule.Sign(e, trust, 120, key(2))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func refuse(t *testing.T, data []byte, e capsule.Evidence, trust capsule.Trust, now int64) {
	t.Helper()
	if r, err := capsule.Verify(data, e, trust, now); err == nil || r != (capsule.Report{}) {
		t.Fatal("untrusted evidence returned an assessment")
	}
}

func TestOfflineVerification(t *testing.T) {
	e := projection()
	s := snapshot(e)
	msg, err := capsule.SnapshotSigningMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	// The custodian signs offline. The root and pin reach the verifier separately.
	signature := ed25519.Sign(key(1), msg)
	trust := capsule.Trust{Root: public(1), SnapshotSHA256: digest(msg), Snapshot: s, Signature: signature}
	data, err := capsule.Sign(e, trust, 120, key(2))
	if err != nil {
		t.Fatal(err)
	}
	expected := projection()
	r, err := capsule.Verify(data, expected, trust, 160)
	if err != nil || !r.Authentic || !r.Complete || r.Observation != capsule.Present ||
		r.RollbackResult != capsule.NotApplicable || r.SignedAt != 120 || r.SnapshotAsOf != 110 ||
		!r.ApprovalExpired || !r.EffectExpired {
		t.Fatalf("historical assessment %+v, %v", r, err)
	}

	// Independently reconstruct the v1 binary vector in the documented order.
	var b bytes.Buffer
	write := func(value any) {
		if err := binary.Write(&b, binary.BigEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	tuple := func(fields ...string) {
		h := sha256.New()
		for _, field := range fields {
			if err := binary.Write(h, binary.BigEndian, uint64(len(field))); err != nil {
				t.Fatal(err)
			}
			h.Write([]byte(field))
		}
		b.Write(h.Sum(nil))
	}
	write(sha256.Sum256(public(2)))
	write([3]uint64{1, 100, 200})
	tuple("test-cluster", "test-node", "one", "claim", "private-target", e.Scope.TargetSHA256, "test-owner")
	grant := bytes.Clone(b.Bytes())
	write([2]uint64{110, 190})
	write(byte(1))
	frame := func(domain string) []byte {
		h := sha256.Sum256(b.Bytes())
		header := binary.BigEndian.AppendUint64([]byte(domain), uint64(len(b.Bytes())))
		return append(append(header, b.Bytes()...), h[:]...)
	}
	if !bytes.Equal(frame("syswarden/evidence-key/v1\x00"), msg) {
		t.Fatal("trust format drift")
	}
	b.Reset()
	write(uint64(120))
	b.Write(grant)
	tuple("test-incident", "test-action", "test-attempt", "verified")
	write([2]uint64{140, 160})
	for _, pin := range []string{e.IncidentSHA256, e.InputSHA256, e.PolicySHA256, e.CatalogSHA256,
		e.PlanSHA256, e.ApprovalSHA256, e.BeforeSHA256, e.AfterSHA256, e.RollbackSHA256} {
		tuple(pin)
	}
	write(byte(1))
	tuple(e.AfterSHA256, e.Observation.EvidenceSHA256)
	write(byte(4))
	body := frame("syswarden/response-evidence/v1\x00")
	if !bytes.Equal(data, append(body, ed25519.Sign(key(2), body)...)) {
		t.Fatal("capsule format drift")
	}
}

func TestMalformedAndTamperedCapsules(t *testing.T) {
	e := projection()
	trust := provision(t, snapshot(e))
	data := sign(t, e, trust)
	for i := range data {
		data[i] ^= 1
		refuse(t, data, e, trust, 120)
		data[i] ^= 1
		refuse(t, data[:i], e, trust, 120)
	}
	refuse(t, append(bytes.Clone(data), 0), e, trust, 120)
	refuse(t, make([]byte, capsule.MaxBytes+1), e, trust, 120)
	refuse(t, trust.Signature, e, trust, 120)
	for _, tag := range []byte{1, 3} {
		msg := data[:len(data)-ed25519.SignatureSize]
		refuse(t, append(bytes.Clone(msg), ed25519.Sign(key(tag), msg)...), e, trust, 120)
	}
	// A valid leaf signature cannot authorize another purpose.
	foreign := bytes.Clone(data[:len(data)-ed25519.SignatureSize])
	foreign[0] ^= 1
	refuse(t, append(foreign, ed25519.Sign(key(2), foreign)...), e, trust, 120)
}

func TestIndependentBindings(t *testing.T) {
	e := projection()
	trust := provision(t, snapshot(e))
	data := sign(t, e, trust)
	other := digest([]byte("other"))
	for _, change := range []func(*capsule.Evidence){
		func(e *capsule.Evidence) { e.Identity.Epoch = "two" },
		func(e *capsule.Evidence) { e.Scope.OwnerID = "other" },
		func(e *capsule.Evidence) { e.Scope.TargetSHA256 = other },
		func(e *capsule.Evidence) { e.IncidentID = "other" },
		func(e *capsule.Evidence) { e.ActionID = "other" },
		func(e *capsule.Evidence) { e.AttemptID = "other" },
		func(e *capsule.Evidence) { e.IncidentSHA256 = other },
		func(e *capsule.Evidence) { e.InputSHA256 = other },
		func(e *capsule.Evidence) { e.PolicySHA256 = other },
		func(e *capsule.Evidence) { e.CatalogSHA256 = other },
		func(e *capsule.Evidence) { e.PlanSHA256 = other },
		func(e *capsule.Evidence) { e.ApprovalSHA256 = other },
		func(e *capsule.Evidence) { e.BeforeSHA256 = other },
		func(e *capsule.Evidence) { e.AfterSHA256 = other; e.Observation.StateSHA256 = other },
		func(e *capsule.Evidence) { e.RollbackSHA256 = other },
		func(e *capsule.Evidence) { e.Observation.EvidenceSHA256 = other },
		func(e *capsule.Evidence) { e.Observation = capsule.Observation{Status: capsule.Redacted} },
		func(e *capsule.Evidence) { e.State = "partial" },
		func(e *capsule.Evidence) { e.ExpiresAt++ },
		func(e *capsule.Evidence) { e.EffectExpiresAt++ },
	} {
		changed := e
		change(&changed)
		if err := changed.Validate(); err != nil {
			t.Fatal(err)
		}
		refuse(t, data, changed, trust, 120)
	}
}

func TestTrustBoundariesAndRotation(t *testing.T) {
	e := projection()
	s := snapshot(e)
	trust := provision(t, s)
	data := sign(t, e, trust)
	refuse(t, data, e, capsule.Trust{}, 120)
	for _, now := range []int64{0, 99, 109, 119, 190, 200} {
		refuse(t, data, e, trust, now)
	}
	for _, change := range []func(*capsule.Trust){
		func(t *capsule.Trust) { t.Root = nil },
		func(t *capsule.Trust) { t.Root = public(3) },
		func(t *capsule.Trust) { t.SnapshotSHA256 = "" },
		func(t *capsule.Trust) { t.Signature = nil },
		func(t *capsule.Trust) { t.Signature = ed25519.Sign(key(1), data) },
		func(t *capsule.Trust) { t.Snapshot.FreshUntil++ },
		func(t *capsule.Trust) { t.Snapshot.Status = 0 },
		func(t *capsule.Trust) { t.Snapshot.Signer = nil },
		func(t *capsule.Trust) { t.Snapshot.Generation = 0 },
	} {
		bad := trust
		change(&bad)
		refuse(t, data, e, bad, 120)
		if out, err := capsule.Sign(e, bad, 120, key(2)); err == nil || out != nil {
			t.Fatal("signed with invalid trust")
		}
	}
	malformed := key(2)
	malformed[0] ^= 1
	for _, k := range []ed25519.PrivateKey{nil, {1}, key(1), key(3), malformed} {
		if out, err := capsule.Sign(e, trust, 120, k); err == nil || out != nil {
			t.Fatal("signed with foreign or malformed key")
		}
	}
	for _, change := range []func(*capsule.Snapshot){
		func(s *capsule.Snapshot) { s.Status = capsule.Revoked },
		func(s *capsule.Snapshot) { s.Signer = public(1) },
		func(s *capsule.Snapshot) { s.Signer = public(3) },
		func(s *capsule.Snapshot) { s.Generation++ },
		func(s *capsule.Snapshot) { s.Scope.OwnerID = "other" },
		func(s *capsule.Snapshot) { s.Identity.NodeID = "other" },
		func(s *capsule.Snapshot) { s.NotAfter = 120 },
		func(s *capsule.Snapshot) { s.NotBefore = 121 },
		func(s *capsule.Snapshot) { s.AsOf = 121 },
	} {
		bad := s
		change(&bad)
		refuse(t, data, e, provision(t, bad), 120)
	}
	s.AsOf = 125
	updated := provision(t, s)
	old := trust
	old.SnapshotSHA256 = updated.SnapshotSHA256
	refuse(t, data, e, old, 130)
	if r, err := capsule.Verify(data, e, updated, 130); err != nil || r.SnapshotAsOf != 125 {
		t.Fatal("fresh status lost unchanged grant")
	}
	s.Generation++
	s.Signer = public(3)
	rotated := provision(t, s)
	refuse(t, data, e, rotated, 130)
	next, err := capsule.Sign(e, rotated, 130, key(3))
	if err != nil {
		t.Fatal(err)
	}
	refuse(t, next, e, trust, 130)
	if _, err := capsule.Verify(next, e, rotated, 130); err != nil {
		t.Fatal(err)
	}
}

func TestDisclosureAndRollback(t *testing.T) {
	e := projection()
	trust := provision(t, snapshot(e))
	e.ActionID = "synthetic-private-credential"
	e.InputSHA256 = hex.EncodeToString(key(3).Seed())
	e.State = "partial"
	e.Observation = capsule.Observation{Status: capsule.Redacted}
	e.RollbackResult = capsule.Observation{Status: capsule.Missing}
	data := sign(t, e, trust)
	for _, secret := range [][]byte{[]byte(e.ActionID), []byte(e.Scope.TargetRef), []byte(e.Identity.NodeID),
		[]byte(e.InputSHA256), key(1).Seed(), key(2).Seed(), key(3).Seed()} {
		if bytes.Contains(data, secret) {
			t.Fatal("private value in projection")
		}
	}
	if r, err := capsule.Verify(data, e, trust, 120); err != nil || !r.Authentic || r.Complete ||
		r.Observation != capsule.Redacted || r.RollbackResult != capsule.Missing {
		t.Fatal("incorrect disclosure report")
	}
	e.Observation.Status = capsule.Missing
	refuse(t, data, e, trust, 120)
	e.State = "rolled_back"
	e.RollbackResult = capsule.Observation{Status: capsule.Present, StateSHA256: e.BeforeSHA256, EvidenceSHA256: digest([]byte("restored"))}
	data = sign(t, e, trust)
	if r, err := capsule.Verify(data, e, trust, 120); err != nil || r.Complete || r.Observation != capsule.Missing {
		t.Fatal("invented observation")
	}
	e.RollbackResult.EvidenceSHA256 = digest([]byte("changed"))
	refuse(t, data, e, trust, 120)
	e.RollbackResult.StateSHA256 = e.AfterSHA256
	if e.Validate() == nil {
		t.Fatal("wrong rollback postcondition")
	}
	e.RollbackResult = capsule.Observation{Status: capsule.Redacted}
	if r, err := capsule.Verify(sign(t, e, trust), e, trust, 120); err != nil || r.Complete || r.RollbackResult != capsule.Redacted {
		t.Fatal("hidden rollback")
	}
}

func TestUnconfirmedRollbackCannotClaimRedaction(t *testing.T) {
	e := projection()
	trust := provision(t, snapshot(e))
	e.Observation = capsule.Observation{Status: capsule.Redacted}
	for _, state := range []string{"partial", "failed"} {
		e.State = state
		e.RollbackResult = capsule.Observation{Status: capsule.Missing}
		raw := sign(t, e, trust)
		got, err := capsule.Verify(raw, e, trust, 120)
		if err != nil || !got.Authentic || got.Complete || got.RollbackResult != capsule.Missing {
			t.Fatal("lost the absent rollback result", state, err)
		}
		e.RollbackResult.Status = capsule.Redacted
		if e.Validate() != capsule.ErrEvidence {
			t.Fatal("an unresolved rollback claimed a withheld confirmation", state)
		}
		if data, err := capsule.Sign(e, trust, 120, key(2)); err != capsule.ErrEvidence || data != nil {
			t.Fatal("signed an invented rollback result", state, err)
		}
		refuse(t, raw, e, trust, 120)
	}
}

func TestCapsuleRequiresIndependentPrivateObservations(t *testing.T) {
	e := projection()
	e.State = "rolled_back"
	e.RollbackResult = capsule.Observation{Status: capsule.Present, StateSHA256: e.BeforeSHA256, EvidenceSHA256: digest([]byte("rollback check"))}
	trust := provision(t, snapshot(e))
	raw := sign(t, e, trust)
	if report, err := capsule.Verify(raw, e, trust, 120); err != nil || !report.Authentic || !report.Complete {
		t.Fatal("independent observations refused", err)
	}
	for _, pin := range []string{e.Scope.TargetSHA256, e.PlanSHA256, e.ApprovalSHA256, e.BeforeSHA256,
		e.AfterSHA256, e.IncidentSHA256, e.InputSHA256, e.PolicySHA256, e.CatalogSHA256, e.RollbackSHA256, e.Observation.EvidenceSHA256} {
		for _, primary := range []bool{false, true} {
			bad := e
			if primary {
				if pin == e.Observation.EvidenceSHA256 {
					continue
				}
				bad.Observation.EvidenceSHA256 = pin
			} else {
				bad.RollbackResult.EvidenceSHA256 = pin
			}
			if data, err := capsule.Sign(bad, trust, 120, key(2)); err != capsule.ErrEvidence || data != nil {
				t.Fatal("signed a reused commitment", err)
			}
			if report, err := capsule.Verify(raw, bad, trust, 120); err != capsule.ErrEvidence || report != (capsule.Report{}) {
				t.Fatal("assessed a reused commitment", err)
			}
		}
	}
	for _, status := range []capsule.Status{capsule.Present, capsule.Redacted} {
		if status == capsule.Redacted {
			e.Observation, e.RollbackResult = capsule.Observation{Status: status}, capsule.Observation{Status: status}
		}
		for _, item := range []any{e, &e, e.Observation, &e.RollbackResult} {
			if data, err := json.Marshal([]any{item}); !errors.Is(err, capsule.ErrEvidence) || data != nil {
				t.Fatal("private projection leaked through JSON")
			}
		}
		if report, err := capsule.Verify(sign(t, e, trust), e, trust, 120); err != nil || report.Complete != (status == capsule.Present) {
			t.Fatal("wrong signed disclosure status", err)
		}
	}
}

func TestUncertainEffectsAndDeadlines(t *testing.T) {
	e := projection()
	trust := provision(t, snapshot(e))
	e.Observation = capsule.Observation{Status: capsule.Missing}
	for _, state := range []string{"pending", "failed", "partial", "expired"} {
		e.State = state
		data, err := capsule.Sign(e, trust, 160, key(2))
		if err != nil {
			t.Fatal(err)
		}
		if r, err := capsule.Verify(data, e, trust, 160); err != nil || r.Complete || r.Observation != capsule.Missing || !r.EffectExpired {
			t.Fatal("missing observation promoted")
		}
	}
	if out, err := capsule.Sign(e, trust, 159, key(2)); err == nil || out != nil {
		t.Fatal("premature expiry")
	}
	e.EffectExpiresAt = 0
	if e.Validate() == nil {
		t.Fatal("expiry without an effect deadline")
	}
	e.State = "partial"
	e.RollbackResult.Status = capsule.Missing
	if e.Validate() == nil {
		t.Fatal("unexpected rollback without a separate restoration plan")
	}
	e.RollbackResult.Status = capsule.NotApplicable
	if r, err := capsule.Verify(sign(t, e, trust), e, trust, 160); err != nil || r.EffectExpired || !r.ApprovalExpired || r.Complete {
		t.Fatal("wrong effect expiry report")
	}
}

func TestInvalidProjections(t *testing.T) {
	e := projection()
	trust := provision(t, snapshot(e))
	for _, change := range []func(*capsule.Evidence){
		func(e *capsule.Evidence) { e.ActionID = strings.Repeat("x", 129) },
		func(e *capsule.Evidence) { e.AttemptID = "invalid\n" },
		func(e *capsule.Evidence) { e.IncidentID = "" },
		func(e *capsule.Evidence) { e.PolicySHA256 = strings.ToUpper(e.PolicySHA256) },
		func(e *capsule.Evidence) { e.InputSHA256 = strings.Repeat("0", 64) },
		func(e *capsule.Evidence) { e.ExpiresAt = 0 },
		func(e *capsule.Evidence) { e.EffectExpiresAt = -1 },
		func(e *capsule.Evidence) { e.State = "unrecognized" },
		func(e *capsule.Evidence) { e.State = "pending" },
		func(e *capsule.Evidence) {
			e.State = "applied"
			e.Observation = capsule.Observation{Status: capsule.Missing}
		},
		func(e *capsule.Evidence) { e.RollbackResult.Status = capsule.Missing },
		func(e *capsule.Evidence) { e.State = "rolled_back" },
		func(e *capsule.Evidence) { e.Observation.Status = 0 },
		func(e *capsule.Evidence) { e.Observation.Status = capsule.Redacted },
		func(e *capsule.Evidence) { e.Observation.StateSHA256 = e.BeforeSHA256 },
		func(e *capsule.Evidence) { e.Observation.EvidenceSHA256 = "" },
		func(e *capsule.Evidence) { e.Observation = capsule.Observation{Status: capsule.Missing} },
		func(e *capsule.Evidence) { e.RollbackResult = e.Observation },
	} {
		bad := e
		change(&bad)
		if out, err := capsule.Sign(bad, trust, 120, key(2)); err == nil || out != nil {
			t.Fatal("signed invalid projection")
		}
	}
}
