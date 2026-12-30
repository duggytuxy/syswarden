package capsule_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"syswarden-core/capsule"
)

func TestAuditedIntegrityDeliveryRequiresExactFreshAcknowledgement(t *testing.T) {
	e, trust, proof := integrityFixture(t)
	input, err := capsule.EncodeIntegrityVerifierInput(e, trust, 121)
	if err != nil {
		t.Fatal(err)
	}
	g := capsule.IntegrityDeliveryGrant{
		RecipientSHA256: digest([]byte("private recipient")), ProofSHA256: digest(proof),
		VerifierSHA256: digest(input), Now: time.Unix(125, 1),
	}
	type review = capsule.IntegrityDeliveryReview
	resolve := func() (capsule.IntegrityDeliveryGrant, error) { return g, nil }
	var committed review
	report, err := capsule.VerifyAuditedIntegrityDelivery(proof, input, resolve, func(r review) (review, error) {
		committed = r
		return r, nil
	})
	if err != nil || !report.Authentic || !report.Redacted || committed.Attempt == "" ||
		committed.RecipientSHA256 != g.RecipientSHA256 || committed.ProofSHA256 != g.ProofSHA256 ||
		committed.VerifierSHA256 != g.VerifierSHA256 || committed.CheckedAt != g.Now.UTC() {
		t.Fatal("review did not bind the recipient and both exact transfers", err)
	}
	if data, err := json.Marshal(committed); err != nil || string(data) != "{}" {
		t.Fatal("private audit record serialized", err)
	}
	denied := func(got capsule.IntegrityReport, err error) {
		t.Helper()
		if err != capsule.ErrCapsule || got != (capsule.IntegrityReport{}) {
			t.Fatal("released disputed report or private diagnostic")
		}
	}
	denied(capsule.VerifyAuditedIntegrityDelivery(proof, input, resolve, nil))
	for _, scenario := range []string{"prior receipt", "uncertain", "recipient", "input", "proof", "time"} {
		t.Run(scenario, func(t *testing.T) {
			calls := 0
			denied(capsule.VerifyAuditedIntegrityDelivery(proof, input, resolve, func(r review) (review, error) {
				calls++
				if r.Attempt == committed.Attempt {
					t.Fatal("repeated attempt identifier")
				}
				switch scenario {
				case "prior receipt":
					return committed, nil
				case "uncertain":
					return r, errors.New("private storage diagnostic")
				case "recipient":
					r.RecipientSHA256 = g.ProofSHA256
				case "input":
					r.VerifierSHA256 = g.ProofSHA256
				case "proof":
					r.ProofSHA256 = g.VerifierSHA256
				case "time":
					r.CheckedAt = r.CheckedAt.Add(time.Nanosecond)
				}
				return r, nil
			}))
			if calls != 1 {
				t.Fatal("missing or repeated recording attempt")
			}
		})
	}
	for _, scenario := range []string{"denied before audit", "revoked", "reassigned", "backward", "expired", "input bytes", "proof bytes", "unchanged"} {
		t.Run(scenario, func(t *testing.T) {
			data, raw := bytes.Clone(proof), bytes.Clone(input)
			lookups, records := 0, 0
			got, err := capsule.VerifyAuditedIntegrityDelivery(data, raw, func() (capsule.IntegrityDeliveryGrant, error) {
				lookups++
				grant := g
				if lookups == 2 {
					if scenario == "denied before audit" {
						return grant, errors.New("private refusal")
					}
					grant.Now = g.Now.Add(time.Nanosecond)
				}
				if lookups == 3 {
					grant.Now = g.Now.Add(2 * time.Nanosecond)
					switch scenario {
					case "revoked":
						return grant, errors.New("private revocation")
					case "reassigned":
						grant.RecipientSHA256 = digest([]byte("another recipient"))
					case "backward":
						grant.Now = g.Now
					case "expired":
						grant.Now = time.Unix(e.ValidUntil, 0)
					}
				}
				return grant, nil
			}, func(r review) (review, error) {
				records++
				if lookups != 2 || r.CheckedAt != g.Now.UTC().Add(time.Nanosecond) {
					t.Fatal("recorded before the second grant")
				}
				switch scenario {
				case "input bytes":
					raw[0] ^= 1
				case "proof bytes":
					data[0] ^= 1
				}
				return r, nil
			})
			if scenario == "denied before audit" {
				if records != 0 || lookups != 2 {
					t.Fatal("recorded a refused review")
				}
			} else if records != 1 || lookups != 3 {
				t.Fatal("missing final authorization after audit")
			}
			if scenario == "unchanged" {
				if got != report || err != nil {
					t.Fatal("audit changed the redacted report", err)
				}
				return
			}
			denied(got, err)
		})
	}
}
