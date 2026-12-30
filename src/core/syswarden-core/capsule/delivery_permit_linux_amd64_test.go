package capsule_test

import (
	"bytes"
	"testing"
	"time"

	"syswarden-core/capsule"
)

func TestIntegrityDeliveryPermitRequiresCanonicalLocalAuthority(t *testing.T) {
	g := capsule.IntegrityDeliveryGrant{
		RecipientSHA256: digest([]byte("private audience")), VerifierSHA256: digest([]byte("private verifier")),
		ProofSHA256: digest([]byte("proof")), Now: time.Unix(125, 0),
	}
	const uid = 42
	data, err := capsule.EncodeIntegrityDeliveryPermit(g, uid, 135)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{g.Now, time.Unix(134, 999999999)} {
		want := g
		want.Now = at
		if got, err := capsule.ResolveIntegrityDeliveryPermit(data, uid, at); err != nil || got != want {
			t.Fatal("lost the exact grant or inspection time", err)
		}
	}
	deny := func(raw []byte, id int, at time.Time) {
		t.Helper()
		got, err := capsule.ResolveIntegrityDeliveryPermit(raw, id, at)
		if got != (capsule.IntegrityDeliveryGrant{}) || err != capsule.ErrCapsule {
			t.Fatal("released disputed authority")
		}
	}
	deny(data, uid+1, g.Now)
	deny(data, uid, g.Now.Add(-time.Nanosecond))
	deny(data, uid, time.Unix(135, 0))
	for _, raw := range [][]byte{
		nil, append(bytes.Clone(data), '\n'), make([]byte, capsule.MaxIntegrityPermitBytes+1),
		bytes.Replace(data, []byte(`"uid":42`), []byte(`"uid":42,"uid":42`), 1),
		bytes.Replace(data, []byte("delivery.v1"), []byte("delivery.v2"), 1),
		bytes.Replace(data, []byte(g.RecipientSHA256), bytes.Repeat([]byte("0"), 64), 1),
		bytes.Replace(data, []byte(g.VerifierSHA256), []byte("missing"), 1),
		bytes.Replace(data, []byte(g.ProofSHA256), []byte("missing"), 1),
	} {
		deny(raw, uid, g.Now)
	}
	for _, bad := range []struct {
		id    int
		until int64
	}{{uid, 125}, {uid, 125 + 86401}, {-1, 135}, {4294967295, 135}} {
		if raw, err := capsule.EncodeIntegrityDeliveryPermit(g, bad.id, bad.until); err != capsule.ErrCapsule || raw != nil {
			t.Fatal("accepted invalid identity or time")
		}
	}
	g.Now = g.Now.Add(time.Nanosecond)
	if raw, err := capsule.EncodeIntegrityDeliveryPermit(g, uid, 135); err != capsule.ErrCapsule || raw != nil {
		t.Fatal("rounded the start of authority down")
	}
}
