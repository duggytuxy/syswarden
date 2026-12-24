//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"syswarden-core/capsule"
)

type outcomeCase struct {
	view     IncidentReview
	access   IncidentAccess
	verifier OfflineReview
	pins     OutcomePins
	files    []*os.File
	capsule  *os.File
	at       time.Time
	timeline []OutcomeStep
}

// Model an independent inspection with the expected fixture observations.
// The tests below substitute one measured property at a time.
func outcomeInspection(r Receipt, event Event, unrelated string) OutcomeInspection {
	p := r.plan
	o := observe(r, event)
	procedure := p.VerificationSHA256
	switch event {
	case Expired:
		procedure = p.Access.LocalExpirySHA256
	case RollbackStarted, RolledBack:
		procedure = p.RollbackSHA256
	}
	return OutcomeInspection{
		Event: event, At: o.At, PlanSHA256: o.PlanSHA256, PreviousSHA256: o.PreviousSHA256,
		Identity: p.Identity, Scope: p.Scope, Kind: p.Kind, Address: p.Address,
		Access: p.Access, Artifact: p.Artifact, ProcedureSHA256: procedure, StateSHA256: o.StateSHA256,
		OwnershipSHA256: o.OwnershipSHA256, UnrelatedSHA256: unrelated, AccessPreserved: true,
	}
}

func newOutcomeCase(t *testing.T, kind string, events ...Event) *outcomeCase {
	t.Helper()
	return newOutcomeCaseWithPlan(t, kind, nil, events...)
}

func newOutcomeCaseWithPlan(t *testing.T, kind string, edit func(*Plan), events ...Event) *outcomeCase {
	t.Helper()
	dir, basis := privateDir(t, ""), journalBasis(t)
	q, selected := incidentAttempt(t, basis, kind, edit)
	r, err := BeginForIncident(dir, q, basis, func() (IncidentPins, time.Time, error) {
		return selected, time.Unix(q.Inspection.ObservedAt, 0), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	c := &outcomeCase{
		pins:     OutcomePins{IncidentPins: selected, UnrelatedSHA256: fingerprint([]byte("retained unrelated policy"))},
		timeline: []OutcomeStep{{Event: started, At: r.at}},
	}
	for i, event := range events {
		check := outcomeInspection(r, event, c.pins.UnrelatedSHA256)
		o, raw, err := r.PrepareOutcome(c.pins.UnrelatedSHA256, check)
		if err != nil || len(raw) == 0 || o.EvidenceSHA256 != fingerprint(raw) {
			t.Fatal("invalid inspection", event, err)
		}
		c.files = append(c.files, receivedFixture(t, raw))
		c.pins.InspectionSHA256[i] = fingerprint(raw)
		c.timeline = append(c.timeline, OutcomeStep{Event: event, At: check.At})
		r, err = Record(dir, r, o)
		if err != nil {
			t.Fatal("recording inspection", err)
		}
	}
	c.checkpoint(t, dir, q, r)
	c.view.Basis = basis
	return c
}

func (c *outcomeCase) checkpoint(t *testing.T, dir *os.File, q Request, r Receipt) {
	t.Helper()
	signed := signedReview(t, dir, q, r, RedactedOnly)
	c.view = IncidentReview{Directory: signed.dir, Reader: signed.reader, Selection: signed.item,
		Request: q, Trust: signed.trust, Capsule: signed.raw, Basis: c.view.Basis}
	c.access = IncidentAccess{ReviewAccess: signed.access, IncidentPins: c.pins.IncidentPins}
	c.verifier = offlineIncidentInput(c.view, c.access)
	c.pins.ApprovalSHA256, c.pins.HeadSHA256, c.pins.CapsuleSHA256 = signed.access.ApprovalSHA256, signed.access.HeadSHA256, signed.access.CapsuleSHA256
	c.capsule = receivedFixture(t, signed.raw)
	c.at = time.Unix(r.at+10, 0)
}

func (c *outcomeCase) current() (OutcomePins, time.Time, error) {
	return c.pins, c.at, nil
}

func requireNoOutcome(t *testing.T, result OutcomeReview, err error) {
	t.Helper()
	if err != ErrProjection || !reflect.DeepEqual(result, OutcomeReview{}) {
		t.Fatal("a refused comparison released private evidence", err)
	}
}

func TestOutcomeReconstructsVerifiedRollback(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		for _, late := range []bool{false, true} {
			events := []Event{Applied, Verified}
			if late {
				events = append(events, Expired)
			}
			t.Run(kind+"/"+string(events[len(events)-1]), func(t *testing.T) {
				c := newOutcomeCase(t, kind, append(events, RollbackStarted, RolledBack)...)
				for _, file := range c.files {
					if _, err := file.Seek(3, io.SeekStart); err != nil {
						t.Fatal(err)
					}
				}
				dir := privateDir(t, c.view.Directory.Name())
				r := c.view.Selection.History
				c.view.Reader, c.view.Selection = nil, Selection{}
				calls := 0
				got, err := c.verifier.VerifyReceivedOutcome(dir, c.capsule, c.view.Basis, c.files, func() (OutcomePins, time.Time, error) {
					calls++
					return c.current()
				})
				if err != nil || calls != 2 || got.History != "rolled_back" || got.Kind != kind ||
					!slices.Equal(got.Timeline, c.timeline) || got.RestoredAtOrAfterExpiry != late ||
					!got.Evidence.Authentic || got.Evidence.Complete || got.Evidence.EffectExpired != late ||
					got.Evidence.Observation != capsule.Redacted || got.Evidence.RollbackResult != capsule.Redacted {
					t.Fatal("incorrect historical restoration or timing", err)
				}
				for _, value := range []any{got, c.pins} {
					if data, err := json.Marshal(value); err != nil || string(data) != "{}" {
						t.Fatal("private comparison became an export")
					}
				}
				for _, file := range c.files {
					if pos, err := file.Seek(0, io.SeekCurrent); err != nil || pos != 3 {
						t.Fatal("moved the inspection cursor", err)
					}
				}
				if resumed, err := Recover(dir, r.plan, r.approvalHash, r.head); err != nil || resumed != r {
					t.Fatal("comparison changed the acknowledged transaction", err)
				}
			})
		}
	}
}

func TestOutcomeReviewSeparatesExpiryAndRestoration(t *testing.T) {
	c := newOutcomeCaseWithPlan(t, Block, func(p *Plan) {
		p.ExpiresAt = p.IssuedAt + 40
		p.EffectExpiresAt = p.ExpiresAt
	}, Applied, Verified, RollbackStarted, RolledBack)
	calls := 0
	got, err := c.verifier.VerifyReceivedOutcome(c.view.Directory, c.capsule, c.view.Basis, c.files, func() (OutcomePins, time.Time, error) {
		calls++
		if calls == 2 {
			c.at = time.Unix(c.view.Request.Trust.Expected.EffectExpiresAt, 0)
		}
		return c.current()
	})
	if err != nil || calls != 2 || !got.Evidence.EffectExpired || !got.Evidence.ApprovalExpired || got.RestoredAtOrAfterExpiry || got.History != "rolled_back" {
		t.Fatal("later assessment changed the restoration time", err)
	}
}

func TestOutcomeRefusesSignedRollbackFailure(t *testing.T) {
	c := newOutcomeCase(t, Isolate, Applied, Verified, RollbackStarted)
	r := c.view.Selection.History
	failed, err := Record(c.view.Directory, r, observe(r, Failed))
	if err != nil {
		t.Fatal(err)
	}
	c.checkpoint(t, c.view.Directory, c.view.Request, failed)
	history, err := c.verifier.VerifyReceivedIncident(c.view.Directory, c.capsule, c.view.Basis, func() (IncidentPins, time.Time, error) {
		return c.pins.IncidentPins, c.at, nil
	})
	if err != nil || !history.Evidence.Authentic || history.History != "failed" || history.Evidence.RollbackResult != capsule.Missing {
		t.Fatal("lost the signed failed attempt", err)
	}
	got, err := c.verifier.VerifyReceivedOutcome(c.view.Directory, c.capsule, c.view.Basis, c.files, c.current)
	requireNoOutcome(t, got, err)
	checkOutcomeRecipient(t, c, "")
}

func TestOutcomeRefusesMixedHistoryWithoutVerification(t *testing.T) {
	c := newOutcomeCase(t, Block)
	dir, r := c.view.Directory, c.view.Selection.History
	// The general log permits expiry before a distinct verification.
	for _, event := range []Event{Applied, Expired} {
		next, err := Record(dir, r, observe(r, event))
		if err != nil {
			t.Fatal("ordinary history refused", err)
		}
		r = next
	}
	for i, event := range []Event{RollbackStarted, RolledBack} {
		check := outcomeInspection(r, event, c.pins.UnrelatedSHA256)
		o, raw, err := r.PrepareOutcome(c.pins.UnrelatedSHA256, check)
		if err != nil {
			t.Fatal(err)
		}
		c.files = append(c.files, receivedFixture(t, raw))
		c.pins.InspectionSHA256[i] = fingerprint(raw)
		r, err = Record(dir, r, o)
		if err != nil {
			t.Fatal(err)
		}
	}
	c.checkpoint(t, dir, c.view.Request, r)
	history, err := c.verifier.VerifyReceivedIncident(dir, c.capsule, c.view.Basis, func() (IncidentPins, time.Time, error) {
		return c.pins.IncidentPins, c.at, nil
	})
	if err != nil || history.History != "rolled_back" || !history.Evidence.Authentic {
		t.Fatal("valid ordinary history lost", err)
	}
	got, err := c.verifier.VerifyReceivedOutcome(dir, c.capsule, c.view.Basis, c.files, c.current)
	requireNoOutcome(t, got, err)
	if recovered, err := Recover(dir, r.plan, r.approvalHash, r.head); err != nil || recovered != r {
		t.Fatal("refusal changed the ordinary history", err)
	}
}

func TestOutcomeChecksTypedPostconditions(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			c := newOutcomeCase(t, kind, Applied)
			r := c.view.Selection.History
			baseline := c.pins.UnrelatedSHA256
			original := outcomeInspection(r, Verified, baseline)
			if data, err := json.Marshal(original); !errors.Is(err, ErrProjection) || len(data) != 0 {
				t.Fatal("private inspection became an export")
			}
			reject := func(r Receipt, pin string, check OutcomeInspection) {
				t.Helper()
				o, raw, err := r.PrepareOutcome(pin, check)
				if err != ErrTransition || o != (Observation{}) || raw != nil {
					t.Fatal("accepted a substituted inspection", err)
				}
			}
			changes := map[string]func(*OutcomeInspection){
				"epoch":     func(i *OutcomeInspection) { i.Identity.Epoch = "other" },
				"head":      func(i *OutcomeInspection) { i.PreviousSHA256 = i.PlanSHA256 },
				"plan":      func(i *OutcomeInspection) { i.PlanSHA256 = i.PreviousSHA256 },
				"control":   func(i *OutcomeInspection) { i.Scope.ControlID = "other" },
				"target":    func(i *OutcomeInspection) { i.Scope.TargetRef = "other" },
				"owner":     func(i *OutcomeInspection) { i.Scope.OwnerID = "other" },
				"ownership": func(i *OutcomeInspection) { i.OwnershipSHA256 = i.PlanSHA256 },
				"unrelated": func(i *OutcomeInspection) { i.UnrelatedSHA256 = i.StateSHA256 },
				"procedure": func(i *OutcomeInspection) { i.ProcedureSHA256 = r.plan.RollbackSHA256 },
				"state":     func(i *OutcomeInspection) { i.StateSHA256 = r.plan.BeforeSHA256 },
				"access":    func(i *OutcomeInspection) { i.AccessPreserved = false },
				"earlier":   func(i *OutcomeInspection) { i.At = r.at - 1 },
			}
			if kind == Quarantine {
				changes["replacement object"] = func(i *OutcomeInspection) { i.Artifact.ObjectID = "other" }
				changes["artifact owner"] = func(i *OutcomeInspection) { i.Artifact.OwnerID = "other" }
				changes["metadata"] = func(i *OutcomeInspection) { i.Artifact.MetadataSHA256 = i.StateSHA256 }
				changes["evidence"] = func(i *OutcomeInspection) { i.Artifact.EvidenceSHA256 = i.StateSHA256 }
				changes["recovery copy"] = func(i *OutcomeInspection) { i.Artifact.RecoverySHA256 = i.StateSHA256 }
			} else {
				changes["address"] = func(i *OutcomeInspection) { i.Address = "192.0.2.9" }
				changes["SSH"] = func(i *OutcomeInspection) { i.Access.SSHSHA256 = i.StateSHA256 }
				changes["console"] = func(i *OutcomeInspection) { i.Access.ConsoleRecoverySHA256 = i.StateSHA256 }
				changes["HA"] = func(i *OutcomeInspection) { i.Access.HASHA256 = i.StateSHA256 }
				changes["exclusions"] = func(i *OutcomeInspection) { i.Access.ExclusionsSHA256 = i.StateSHA256 }
				changes["local expiry"] = func(i *OutcomeInspection) { i.Access.LocalExpirySHA256 = i.StateSHA256 }
				changes["deadline"] = func(i *OutcomeInspection) { i.At = r.plan.EffectExpiresAt }
			}
			for name, change := range changes {
				t.Run(name, func(t *testing.T) {
					check := original
					change(&check)
					reject(r, baseline, check)
				})
			}
			alias := original
			alias.UnrelatedSHA256 = alias.StateSHA256
			reject(r, alias.UnrelatedSHA256, alias)
			review, err := RecoverReviewed(c.view.Directory, c.view.Request, r.approvalHash, r.head, c.at.Unix())
			if err != nil {
				t.Fatal(err)
			}
			reject(review, baseline, original)
			reject(r, baseline, outcomeInspection(r, RollbackStarted, baseline))
			o, _, err := r.PrepareOutcome(baseline, original)
			if err != nil {
				t.Fatal("valid verification refused", err)
			}
			verified, err := Record(c.view.Directory, r, o)
			if err != nil {
				t.Fatal(err)
			}
			rollback := outcomeInspection(verified, RollbackStarted, baseline)
			if kind == Quarantine {
				reject(verified, baseline, rollback)
				return
			}
			o, _, err = verified.PrepareOutcome(baseline, rollback)
			if err != nil {
				t.Fatal(err)
			}
			intent, err := Record(c.view.Directory, verified, o)
			if err != nil {
				t.Fatal(err)
			}
			result := outcomeInspection(intent, RolledBack, baseline)
			result.StateSHA256 = r.plan.AfterSHA256
			reject(intent, baseline, result)
			result = outcomeInspection(intent, RolledBack, baseline)
			result.ProcedureSHA256 = r.plan.VerificationSHA256
			reject(intent, baseline, result)
		})
	}
}

func TestOutcomeRefusesIncompleteOrChangedEvidence(t *testing.T) {
	for _, change := range []string{"intent only", "expiry only", "missing", "extra", "duplicate", "reordered",
		"unused pin", "baseline", "tampered", "noncanonical", "oversize", "replaced", "mode", "revoked",
		"late pin", "late approval", "late head", "late capsule", "clock", "approval", "journal", "log"} {
		t.Run(change, func(t *testing.T) {
			events := []Event{Applied, Verified, RollbackStarted, RolledBack}
			if change == "intent only" {
				events = events[:3]
			}
			if change == "expiry only" {
				events = []Event{Applied, Verified, Expired}
			}
			c := newOutcomeCase(t, Isolate, events...)
			before := c.view.Selection.History
			first, _, ok := readPrivateEvidence(c.files[0], maxOutcomeBytes)
			if !ok {
				t.Fatal("missing inspection")
			}
			switch change {
			case "missing":
				c.files = c.files[1:]
			case "extra":
				c.files = append(c.files, receivedFixture(t, first))
			case "duplicate":
				c.files[1] = c.files[0]
			case "reordered":
				c.files[0], c.files[1] = c.files[1], c.files[0]
				p := &c.pins.InspectionSHA256
				p[0], p[1] = p[1], p[0]
			case "unused pin":
				c.pins.InspectionSHA256[4] = c.pins.PlanSHA256
			case "baseline":
				c.pins.UnrelatedSHA256 = c.pins.IncidentSHA256
			case "tampered":
				first[len(first)-1] ^= 1
				c.files[0] = receivedFixture(t, first)
			case "noncanonical":
				data := append(first, '\n')
				c.pins.InspectionSHA256[0] = fingerprint(data)
				c.files[0] = receivedFixture(t, data)
			case "oversize":
				c.files[0] = receivedFixture(t, bytes.Repeat([]byte{1}, maxOutcomeBytes+1))
			case "approval":
				c.verifier.ApprovalSHA256 = c.pins.IncidentSHA256
			}
			calls := 0
			got, err := c.verifier.VerifyReceivedOutcome(c.view.Directory, c.capsule, c.view.Basis, c.files, func() (OutcomePins, time.Time, error) {
				calls++
				if calls == 2 {
					switch change {
					case "replaced":
						c.files[0] = receivedFixture(t, first)
					case "mode":
						if err := c.files[0].Chmod(0400); err != nil {
							t.Fatal(err)
						}
					case "revoked":
						return OutcomePins{}, c.at, errors.New("withdrawn")
					case "late pin":
						c.pins.InspectionSHA256[0] = c.pins.PlanSHA256
					case "late approval":
						c.pins.ApprovalSHA256 = c.pins.PlanSHA256
					case "late head":
						c.pins.HeadSHA256 = c.pins.PlanSHA256
					case "late capsule":
						c.pins.CapsuleSHA256 = c.pins.PlanSHA256
					case "clock":
						c.at = c.at.Add(-time.Nanosecond)
					case "journal":
						replaceWithCopy(t, c.view.Basis.Directory, c.view.Basis.Name)
					case "log":
						replaceWithCopy(t, c.view.Directory, slot(before.plan))
					}
				}
				return c.current()
			})
			requireNoOutcome(t, got, err)
			if r, err := Recover(c.view.Directory, before.plan, before.approvalHash, before.head); err != nil || r != before {
				t.Fatal("refusal changed the private history", err)
			}
		})
	}
}
