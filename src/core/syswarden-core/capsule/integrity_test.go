package capsule_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"strings"
	"testing"

	"syswarden-core/capsule"
)

const integrityDomain = "syswarden/integrity-evidence/v1\x00"

func provisionIntegrity(t *testing.T, s capsule.Snapshot) capsule.Trust {
	t.Helper()
	msg, err := capsule.IntegritySnapshotSigningMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	return capsule.Trust{Root: public(1), SnapshotSHA256: digest(msg),
		Snapshot: s, Signature: ed25519.Sign(key(1), msg)}
}

func integrityFixture(t *testing.T) (capsule.IntegrityCommitment, capsule.Trust, []byte) {
	t.Helper()
	pin := func(label string) string { return digest([]byte(label)) }
	s := snapshot(projection())
	e := capsule.IntegrityCommitment{
		Identity: s.Identity, SelectionSHA256: pin("selection"), JournalSHA256: pin("checkpoint"),
		BaselineSHA256: pin("baseline"), EventSHA256: pin("comparison"),
		FrameSHA256: pin("private frame"), InputsSHA256: pin("claims and records"),
		Revision: 7, ValidFrom: 115, ValidUntil: 180,
	}
	s.Scope = capsule.IntegrityScope(e.SelectionSHA256)
	trust := provisionIntegrity(t, s)
	data, err := capsule.SignIntegrity(e, trust, 120, key(2))
	if err != nil {
		t.Fatal(err)
	}
	return e, trust, data
}

func refuseIntegrity(t *testing.T, data []byte, e capsule.IntegrityCommitment, trust capsule.Trust, now int64) {
	t.Helper()
	if report, err := capsule.VerifyIntegrity(data, e, trust, now); err == nil || report != (capsule.IntegrityReport{}) {
		t.Fatal("returned an assessment for untrusted integrity evidence")
	}
}

func integrityFrame(domain string, payload []byte) []byte {
	header := binary.BigEndian.AppendUint64([]byte(domain), uint64(len(payload)))
	sum := sha256.Sum256(payload)
	return append(append(header, payload...), sum[:]...)
}

func TestIntegrityOfflineVerification(t *testing.T) {
	e, trust, data := integrityFixture(t)
	want := capsule.IntegrityReport{Authentic: true, Redacted: true, SignedAt: 120, SnapshotAsOf: 110}
	if got, err := capsule.VerifyIntegrity(data, e, trust, 179); err != nil || got != want {
		t.Fatalf("historical assessment %+v, %v", got, err)
	}

	// Construct both v1 frames independently in their exact wire order.
	tuple := func(fields ...string) []byte {
		var b []byte
		for _, field := range fields {
			b = binary.BigEndian.AppendUint64(b, uint64(len(field)))
			b = append(b, field...)
		}
		h := sha256.Sum256(b)
		return h[:]
	}
	u64 := binary.BigEndian.AppendUint64
	id := sha256.Sum256(public(2))
	grant := u64(u64(u64(id[:], 1), 100), 200)
	grant = append(grant, tuple("test-cluster", "test-node", "one", "integrity-review",
		"integrity-selection", e.SelectionSHA256, "integrity-evidence")...)
	root := integrityFrame("syswarden/integrity-evidence-key/v1\x00", append(u64(u64(grant, 110), 190), 1))
	if trust.SnapshotSHA256 != digest(root) || !ed25519.Verify(public(1), root, trust.Signature) {
		t.Fatal("integrity trust format drift")
	}
	body := append(u64(nil, 120), grant...)
	body = append(u64(u64(u64(body, 7), 115), 180), 3)
	for _, pin := range []string{e.SelectionSHA256, e.JournalSHA256, e.BaselineSHA256,
		e.EventSHA256, e.FrameSHA256, e.InputsSHA256} {
		raw, err := hex.DecodeString(pin)
		if err != nil || bytes.Contains(data, raw) || bytes.Contains(data, []byte(pin)) {
			t.Fatal("raw digest disclosed")
		}
		body = append(body, tuple(pin)...)
	}
	msg := integrityFrame(integrityDomain, body)
	if len(data) != 449 || len(data) > capsule.MaxBytes || !bytes.Equal(data, append(msg, ed25519.Sign(key(2), msg)...)) {
		t.Fatal("integrity capsule format drift")
	}
	for _, secret := range [][]byte{[]byte(e.Identity.ClusterID), []byte(e.Identity.NodeID), []byte(e.Identity.Epoch),
		[]byte(trust.Snapshot.Scope.TargetRef), public(1), public(2), key(1).Seed(), key(2).Seed()} {
		if bytes.Contains(data, secret) {
			t.Fatal("private review or key material disclosed")
		}
	}
}

func TestIntegrityTamperingAndReservedFields(t *testing.T) {
	e, trust, data := integrityFixture(t)
	for i := range data {
		data[i] ^= 1
		refuseIntegrity(t, data, e, trust, 120)
		data[i] ^= 1
		refuseIntegrity(t, data[:i], e, trust, 120)
	}
	refuseIntegrity(t, append(bytes.Clone(data), 0), e, trust, 120)
	refuseIntegrity(t, make([]byte, capsule.MaxBytes+1), e, trust, 120)
	msg := bytes.Clone(data[:len(data)-ed25519.SignatureSize])
	refuseIntegrity(t, append(msg, make([]byte, ed25519.SignatureSize)...), e, trust, 120)
	for _, tag := range []byte{1, 3} {
		refuseIntegrity(t, append(msg, ed25519.Sign(key(tag), msg)...), e, trust, 120)
	}

	// Even a fresh signature and a correct payload hash cannot authorize
	// extra fields, an alternate disclosure mode or an invalid signing time.
	body := msg[len(integrityDomain)+8 : len(msg)-sha256.Size]
	check := func(b []byte) {
		t.Helper()
		frame := integrityFrame(integrityDomain, b)
		refuseIntegrity(t, append(frame, ed25519.Sign(key(2), frame)...), e, trust, 120)
	}
	check(append(bytes.Clone(body), 0))
	check(body[:len(body)-sha256.Size])
	for _, status := range []byte{0, 1, 2, 4, 255} {
		b := bytes.Clone(body)
		b[8+88+3*8] = status
		check(b)
	}
	for _, stamp := range []uint64{0, 114, 121, math.MaxUint64} {
		b := bytes.Clone(body)
		binary.BigEndian.PutUint64(b, stamp)
		check(b)
	}
}

func TestIntegrityIndependentBindings(t *testing.T) {
	e, trust, data := integrityFixture(t)
	other := digest([]byte("other"))
	for _, change := range []func(*capsule.IntegrityCommitment){
		func(e *capsule.IntegrityCommitment) { e.Identity.Epoch = "two" },
		func(e *capsule.IntegrityCommitment) { e.SelectionSHA256 = other },
		func(e *capsule.IntegrityCommitment) { e.JournalSHA256 = other },
		func(e *capsule.IntegrityCommitment) { e.BaselineSHA256 = other },
		func(e *capsule.IntegrityCommitment) { e.EventSHA256 = other },
		func(e *capsule.IntegrityCommitment) { e.FrameSHA256 = other },
		func(e *capsule.IntegrityCommitment) { e.InputsSHA256 = other },
		func(e *capsule.IntegrityCommitment) { e.Revision++ },
		func(e *capsule.IntegrityCommitment) { e.ValidFrom++ },
		func(e *capsule.IntegrityCommitment) { e.ValidUntil++ },
	} {
		changed := e
		change(&changed)
		if err := changed.Validate(); err != nil {
			t.Fatal(err)
		}
		refuseIntegrity(t, data, changed, trust, 120)
	}
}

func TestIntegrityInvalidProjection(t *testing.T) {
	e, trust, data := integrityFixture(t)
	for _, change := range []func(*capsule.IntegrityCommitment){
		func(e *capsule.IntegrityCommitment) { e.Identity.NodeID = "" },
		func(e *capsule.IntegrityCommitment) { e.SelectionSHA256 = strings.Repeat("0", 64) },
		func(e *capsule.IntegrityCommitment) { e.JournalSHA256 = "" },
		func(e *capsule.IntegrityCommitment) { e.BaselineSHA256 = strings.ToUpper(e.BaselineSHA256) },
		func(e *capsule.IntegrityCommitment) { e.EventSHA256 += "a" },
		func(e *capsule.IntegrityCommitment) { e.FrameSHA256 = strings.Repeat("g", 64) },
		func(e *capsule.IntegrityCommitment) { e.InputsSHA256 = strings.Repeat("0", 64) },
		func(e *capsule.IntegrityCommitment) { e.Revision = 0 },
		func(e *capsule.IntegrityCommitment) { e.Revision = math.MaxUint64 },
		func(e *capsule.IntegrityCommitment) { e.ValidFrom = 0 },
		func(e *capsule.IntegrityCommitment) { e.ValidUntil = e.ValidFrom },
		func(e *capsule.IntegrityCommitment) { e.ValidUntil = e.ValidFrom + 86401 },
		func(e *capsule.IntegrityCommitment) { e.ValidFrom, e.ValidUntil = 253402300799, 253402300800 },
	} {
		bad := e
		change(&bad)
		if bad.Validate() == nil {
			t.Fatal("accepted invalid projection")
		}
		if out, err := capsule.SignIntegrity(bad, trust, 120, key(2)); err == nil || out != nil {
			t.Fatal("signed invalid projection")
		}
		refuseIntegrity(t, data, bad, trust, 120)
	}
}

func TestIntegritySeparatePurposes(t *testing.T) {
	e, trust, data := integrityFixture(t)
	s := trust.Snapshot
	for _, change := range []func(*capsule.Snapshot){
		func(s *capsule.Snapshot) { s.Scope.ControlID = "other" },
		func(s *capsule.Snapshot) { s.Scope.TargetRef = "other" },
		func(s *capsule.Snapshot) { s.Scope.OwnerID = "other" },
		func(s *capsule.Snapshot) { s.Scope.TargetSHA256 = strings.Repeat("0", 64) },
	} {
		bad := s
		change(&bad)
		if msg, err := capsule.IntegritySnapshotSigningMessage(bad); err == nil || msg != nil {
			t.Fatal("authorized another scope")
		}
	}

	// Even identical grants and keys must use separate root signatures.
	response := projection()
	response.Scope = s.Scope
	responseTrust := provision(t, s)
	responseData := sign(t, response, responseTrust)
	refuse(t, responseData, response, trust, 120)
	refuse(t, data, response, responseTrust, 120)
	refuseIntegrity(t, data, e, responseTrust, 120)
	refuseIntegrity(t, responseData, e, trust, 120)
	if out, err := capsule.SignIntegrity(e, responseTrust, 120, key(2)); err == nil || out != nil {
		t.Fatal("response trust authorized an integrity proof")
	}
	if out, err := capsule.Sign(response, trust, 120, key(2)); err == nil || out != nil {
		t.Fatal("integrity trust authorized a response proof")
	}
	trust.Signature, responseTrust.Signature = responseTrust.Signature, trust.Signature
	refuse(t, responseData, response, responseTrust, 120)
	refuseIntegrity(t, data, e, trust, 120)
}

func TestIntegrityTrustAndRotation(t *testing.T) {
	e, trust, data := integrityFixture(t)
	malformed := key(2)
	malformed[0] ^= 1
	for _, k := range []ed25519.PrivateKey{nil, {1}, key(1), key(3), malformed} {
		if out, err := capsule.SignIntegrity(e, trust, 120, k); err == nil || out != nil {
			t.Fatal("signed with wrong or malformed key")
		}
	}
	reject := func(bad capsule.Trust) {
		t.Helper()
		refuseIntegrity(t, data, e, bad, 130)
		if out, err := capsule.SignIntegrity(e, bad, 120, key(2)); err == nil || out != nil {
			t.Fatal("signed without current trust")
		}
	}
	reject(capsule.Trust{})
	for _, change := range []func(*capsule.Trust){
		func(t *capsule.Trust) { t.Root = public(3) },
		func(t *capsule.Trust) { t.Signature = nil },
		func(t *capsule.Trust) { t.SnapshotSHA256 = "" },
		func(t *capsule.Trust) { t.Snapshot.Status = 255 },
		func(t *capsule.Trust) { t.Snapshot.Generation = 0 },
		func(t *capsule.Trust) { t.Snapshot.Signer = nil },
		func(t *capsule.Trust) { t.Snapshot.FreshUntil++ },
	} {
		bad := trust
		change(&bad)
		reject(bad)
	}
	for _, change := range []func(*capsule.Snapshot){
		func(s *capsule.Snapshot) { s.Status = capsule.Revoked },
		func(s *capsule.Snapshot) { s.Identity.NodeID = "other" },
		func(s *capsule.Snapshot) { s.Scope.TargetSHA256 = digest([]byte("other")) },
		func(s *capsule.Snapshot) { s.NotBefore = 121 },
		func(s *capsule.Snapshot) { s.AsOf = 121 },
	} {
		bad := trust.Snapshot
		change(&bad)
		reject(provisionIntegrity(t, bad))
	}

	s := trust.Snapshot
	s.Signer = public(1)
	if out, err := capsule.SignIntegrity(e, provisionIntegrity(t, s), 120, key(1)); err == nil || out != nil {
		t.Fatal("root authorized itself as signer")
	}
	s = trust.Snapshot
	s.Generation++
	refuseIntegrity(t, data, e, provisionIntegrity(t, s), 130)
	s.Signer = public(3)
	rotated := provisionIntegrity(t, s)
	rollback := trust
	rollback.SnapshotSHA256 = rotated.SnapshotSHA256
	reject(rollback)
	reject(rotated)
	next, err := capsule.SignIntegrity(e, rotated, 130, key(3))
	if err != nil {
		t.Fatal(err)
	}
	refuseIntegrity(t, next, e, trust, 130)
	if _, err := capsule.VerifyIntegrity(next, e, rotated, 130); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrityHalfOpenIntervals(t *testing.T) {
	e, trust, data := integrityFixture(t)
	for _, now := range []int64{0, 119, 180} {
		refuseIntegrity(t, data, e, trust, now)
	}
	for _, at := range []int64{114, 180} {
		if out, err := capsule.SignIntegrity(e, trust, at, key(2)); err == nil || out != nil {
			t.Fatal("signed outside the disclosure interval")
		}
	}

	e.ValidFrom = 120
	e.ValidUntil = e.ValidFrom + 86400
	for _, grantExpiresFirst := range []bool{false, true} {
		s := trust.Snapshot
		s.NotBefore, s.AsOf = 120, 120
		if grantExpiresFirst {
			s.NotAfter = 190
			s.FreshUntil = 200
		}
		current := provisionIntegrity(t, s)
		proof, err := capsule.SignIntegrity(e, current, 120, key(2))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := capsule.VerifyIntegrity(proof, e, current, 189); err != nil {
			t.Fatal(err)
		}
		refuseIntegrity(t, proof, e, current, 190)
		if out, err := capsule.SignIntegrity(e, current, 190, key(2)); err == nil || out != nil {
			t.Fatal("signed with expired trust")
		}
	}
}
