package capsule_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"syswarden-core/capsule"
)

func TestIntegrityDeliveryRechecksRecipientAndBothInputs(t *testing.T) {
	e, trust, proof := integrityFixture(t)
	input, err := capsule.EncodeIntegrityVerifierInput(e, trust, 121)
	if err != nil {
		t.Fatal(err)
	}
	grant := capsule.IntegrityDeliveryGrant{
		RecipientSHA256: digest([]byte("private recipient")),
		VerifierSHA256:  digest(input), ProofSHA256: digest(proof), Now: time.Unix(125, 1),
	}
	if raw, err := json.Marshal(grant); err != nil || string(raw) != "{}" {
		t.Fatal("serialized private delivery grant", err)
	}
	calls := 0
	report, err := capsule.VerifyIntegrityDelivery(proof, input, func() (capsule.IntegrityDeliveryGrant, error) {
		calls++
		g := grant
		if calls == 2 {
			g.Now = time.Unix(179, 999999999)
		}
		return g, nil
	})
	want := capsule.IntegrityReport{Authentic: true, Redacted: true, SignedAt: 120, SnapshotAsOf: 110}
	if err != nil || report != want || calls != 2 {
		t.Fatal("recipient did not verify the exact statement", err)
	}
	deny := func(data, raw []byte, resolve func() (capsule.IntegrityDeliveryGrant, error)) {
		t.Helper()
		got, err := capsule.VerifyIntegrityDelivery(data, raw, resolve)
		if got != (capsule.IntegrityReport{}) || err != capsule.ErrCapsule {
			t.Fatal("disputed transfer returned evidence or a private diagnostic")
		}
	}
	deny(proof, input, nil)
	for _, change := range []string{"recipient", "missing recipient", "expired", "rollback", "refused", "input pin", "proof pin", "input bytes", "proof bytes"} {
		t.Run(change, func(t *testing.T) {
			data, raw := bytes.Clone(proof), bytes.Clone(input)
			calls := 0
			deny(data, raw, func() (capsule.IntegrityDeliveryGrant, error) {
				calls++
				g := grant
				if calls == 2 {
					switch change {
					case "recipient":
						g.RecipientSHA256 = digest([]byte("different recipient"))
					case "missing recipient":
						g.RecipientSHA256 = ""
					case "expired":
						g.Now = time.Unix(e.ValidUntil, 0)
					case "rollback":
						g.Now = g.Now.Add(-time.Nanosecond)
					case "refused":
						return g, errors.New("private resolver diagnostic")
					case "input pin":
						g.VerifierSHA256 = g.ProofSHA256
					case "proof pin":
						g.ProofSHA256 = g.VerifierSHA256
					case "input bytes":
						raw[0] ^= 1
					case "proof bytes":
						data[0] ^= 1
					}
				}
				return g, nil
			})
			if calls != 2 {
				t.Fatal("missing recipient refresh")
			}
		})
	}
	// Even a matching external digest cannot authorize ambiguous JSON
	// or replace a missing signature.
	for _, raw := range [][]byte{
		nil, make([]byte, 8193), append(bytes.Clone(input), '\n'),
		bytes.Replace(input, []byte(`{"schema":`), []byte(`{"schema":"unused","schema":`), 1),
		bytes.Replace(input, []byte(`{"schema":`), []byte(`{"unrecognized":0,"schema":`), 1),
		bytes.Replace(input, []byte("verifier.v1"), []byte("verifier.v2"), 1),
	} {
		bad := grant
		bad.VerifierSHA256 = digest(raw)
		deny(proof, raw, func() (capsule.IntegrityDeliveryGrant, error) { return bad, nil })
	}
	changed := bytes.Clone(proof)
	changed[len(changed)-1] ^= 1
	bad := grant
	bad.ProofSHA256 = digest(changed)
	deny(changed, input, func() (capsule.IntegrityDeliveryGrant, error) { return bad, nil })
}

func TestIntegrityDeliveryStopsAtFirstTrustDeadline(t *testing.T) {
	for _, expiry := range []string{"signer", "snapshot"} {
		t.Run(expiry, func(t *testing.T) {
			e, trust, _ := integrityFixture(t)
			s := trust.Snapshot
			if expiry == "signer" {
				s.NotAfter = 160
			} else {
				s.FreshUntil = 160
			}
			trust = provisionIntegrity(t, s)
			proof, err := capsule.SignIntegrity(e, trust, 120, key(2))
			if err != nil {
				t.Fatal(err)
			}
			input, err := capsule.EncodeIntegrityVerifierInput(e, trust, 125)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			got, err := capsule.VerifyIntegrityDelivery(proof, input, func() (capsule.IntegrityDeliveryGrant, error) {
				calls++
				return capsule.IntegrityDeliveryGrant{
					RecipientSHA256: digest([]byte("private recipient")), ProofSHA256: digest(proof),
					VerifierSHA256: digest(input), Now: time.Unix(158+int64(calls), 0),
				}, nil
			})
			if err != capsule.ErrCapsule || calls != 2 || got != (capsule.IntegrityReport{}) {
				t.Fatal("released report at exclusive deadline", err)
			}
		})
	}
}
