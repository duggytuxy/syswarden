//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"syswarden-core/capsule"
)

type unverifiedAppendCase struct {
	*outcomeSender
	prior    Receipt
	prefix   *os.File
	reviewer OfflineReview
	signed   recoveredAppendCase
}

// The signed prefix, private inspections and signed expiry are independent
// of the disputed log. The reviewer receives no writer receipt.
func unverifiedExpiryFixture(t *testing.T, kind string, applied, original bool) *unverifiedAppendCase {
	t.Helper()
	var events []Event
	if applied {
		events = []Event{Applied}
	}
	c := newOutcomeCase(t, kind, events...)
	r := c.view.Selection.History
	check := outcomeInspection(r, Expired, c.pins.UnrelatedSHA256)
	if original {
		check.StateSHA256 = r.plan.BeforeSHA256
		check.At += 17
	}
	o, data, err := r.PrepareUnverifiedExpiry(c.pins.UnrelatedSHA256, check)
	if err != nil || len(data) == 0 || fingerprint(data) != o.EvidenceSHA256 {
		t.Fatal("missing expiry inspection", err)
	}
	return signedInspectionAppend(t, c, o, data)
}

func signedInspectionAppend(t *testing.T, c *outcomeCase, o Observation, data []byte) *unverifiedAppendCase {
	t.Helper()
	prepared := signedInspectionProposal(t, c, o, data)
	if got, err := Record(c.view.Directory, prepared.prior, o); err != nil || got != prepared.signed.next {
		t.Fatal("wrong inspection append", err)
	}
	prepared.reopenAfterAppend(t)
	return prepared
}

func (c *unverifiedAppendCase) reopenAfterAppend(t *testing.T) {
	t.Helper()
	c.view.Directory = privateDir(t, c.view.Directory.Name())
	c.view.Selection, c.view.Reader = Selection{}, nil
}

// Keep both signed expectations independent of the actual write result.
func signedInspectionProposal(t *testing.T, c *outcomeCase, o Observation, data []byte) *unverifiedAppendCase {
	t.Helper()
	r := c.view.Selection.History
	next, _, err := advance(r, o)
	if err != nil {
		t.Fatal(err)
	}
	c.pins.InspectionSHA256[len(c.files)] = fingerprint(data)
	c.files = append(c.files, receivedFixture(t, data))
	c.timeline = append(c.timeline, OutcomeStep{Event: o.Event, At: o.At})
	e, err := next.Evidence(true)
	if err != nil {
		t.Fatal(err)
	}
	c.at = time.Unix(next.at+10, 0)
	trust, key := reviewSigningTrust(t, e, c.at.Unix())
	c.view.Trust, c.verifier.Trust = trust, trust
	signed := recoveredAppendCase{view: c.view, key: key, next: next}
	before, after := signed.sign(t, r, r.at+1, true), signed.sign(t, next, next.at, true)
	v := c.verifier
	v.CapsuleSHA256 = fingerprint(before)
	c.verifier.HeadSHA256, c.verifier.CapsuleSHA256 = next.head, fingerprint(after)
	c.pins.HeadSHA256, c.pins.CapsuleSHA256 = next.head, fingerprint(after)
	c.capsule = receivedFixture(t, after)
	return &unverifiedAppendCase{senderFixture(t, c), r, receivedFixture(t, before), v, signed}
}

func (c *unverifiedAppendCase) compare(current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	return c.reviewer.ReviewUnverifiedExpiry(c.view.Directory, c.prefix, c.capsule, c.view.Basis, c.files, c.source, current)
}

func (c *unverifiedAppendCase) measure() (EffectInspection, time.Time, error) {
	return c.rollbackInspection(), c.at, nil
}

func TestUnverifiedExpiryReplaysOneSignedStep(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		for _, applied := range []bool{false, true} {
			for _, original := range []bool{false, true} {
				c := unverifiedExpiryFixture(t, kind, applied, original)
				next := c.signed.next
				calls := 0
				report, err := c.compare(func() (EffectInspection, time.Time, error) {
					check, now, err := c.measure()
					now = now.Add(time.Duration(calls) * time.Second)
					calls++
					check.ObservedAt = now.Unix()
					if !original {
						check.StateSHA256 = next.plan.BeforeSHA256
					}
					return check, now, err
				})
				expired, fresh := "effect_present", "original_state"
				if original {
					expired, fresh = fresh, expired
				}
				if err != nil || calls != 2 || report.History != "expired" || report.Kind != kind ||
					!slices.Equal(report.Timeline, c.timeline) || report.EffectUntil != next.plan.EffectExpiresAt ||
					report.ExpiryInspectionState != expired || report.ObservedState != fresh || report.ObservedAt != c.at.Unix()+1 ||
					!report.Evidence.EffectExpired || !report.Evidence.ApprovalExpired || !report.Evidence.Authentic ||
					report.Evidence.Complete || report.Evidence.Observation != capsule.Redacted ||
					report.Evidence.RollbackResult != capsule.NotApplicable || !report.Coverage.Missing {
					t.Fatal("lost expiry chronology or promoted an unverified effect", kind, applied, original, err)
				}
				if raw, err := json.Marshal(report); err != nil || string(raw) != "{}" {
					t.Fatal("private comparison became an export")
				}
				if got, err := c.verifier.VerifyReceived(c.view.Directory, c.capsule, c.at.Unix()); err != nil || got != report.Evidence {
					t.Fatal("successor and independent assessment disagree", err)
				}
				outcome, err := c.verifier.VerifyReceivedOutcome(c.view.Directory, c.capsule, c.view.Basis, c.files, c.current)
				requireNoOutcome(t, outcome, err)
				expiry, err := c.expiryReport()
				requireNoExpiry(t, expiry, err)
				c.refuse(t, c.authorize)
				if got, err := Recover(c.view.Directory, next.plan, next.approvalHash, next.head); err != nil || got != next {
					t.Fatal("replay changed the protected history", err)
				}
			}
		}
	}
}

func TestUnverifiedExpiryRequiresOriginalNetworkPlan(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		c := newOutcomeCase(t, kind, Applied)
		r, policy := c.view.Selection.History, c.pins.UnrelatedSHA256
		check := outcomeInspection(r, Expired, policy)
		refuse := func(r Receipt, check OutcomeInspection) {
			t.Helper()
			if got, raw, err := r.PrepareUnverifiedExpiry(policy, check); err != ErrTransition || got != (Observation{}) || raw != nil {
				t.Fatal("invalid inspection produced a private record", err)
			}
		}
		if kind == Quarantine {
			check.At = r.at + 1
			refuse(r, check)
			continue
		}
		if _, _, err := r.PrepareExpiry(policy, check); err != ErrTransition {
			t.Fatal("missing verification entered the verified expiry path")
		}
		review := r
		review.reviewOnly = true
		refuse(review, check)
		verified := newOutcomeCase(t, kind, Applied, Verified).view.Selection.History
		refuse(verified, outcomeInspection(verified, Expired, policy))
		for _, change := range []func(*OutcomeInspection){
			func(i *OutcomeInspection) { i.Event = Verified },
			func(i *OutcomeInspection) { i.At-- },
			func(i *OutcomeInspection) { i.ProcedureSHA256 = r.plan.RollbackSHA256 },
			func(i *OutcomeInspection) { i.StateSHA256 = policy },
			func(i *OutcomeInspection) { i.PreviousSHA256 = policy },
			func(i *OutcomeInspection) { i.AccessPreserved = false },
			func(i *OutcomeInspection) { i.Access.LocalExpirySHA256 = policy },
			func(i *OutcomeInspection) { i.UnrelatedSHA256 = r.plan.AfterSHA256 },
		} {
			bad := check
			change(&bad)
			refuse(r, bad)
		}
		fixture := unverifiedExpiryFixture(t, kind, true, true)
		for _, change := range []string{"target", "owner", "timer", "SSH", "HA", "console", "policy", "access", "stale", "state"} {
			t.Run(kind+"/"+change, func(t *testing.T) {
				calls := 0
				report, err := fixture.compare(func() (EffectInspection, time.Time, error) {
					calls++
					i, now, err := fixture.measure()
					if calls == 2 {
						switch change {
						case "target":
							if kind == Block {
								i.Plan.Address = "192.0.2.199"
							} else {
								i.Plan.Scope.TargetRef = "other"
							}
							digest, err := i.Plan.TargetDigest()
							if err != nil || digest == i.Plan.Scope.TargetSHA256 {
								t.Fatal("invalid replacement fixture", err)
							}
							i.Plan.Scope.TargetSHA256 = digest
						case "owner":
							i.Plan.OwnershipSHA256 = policy
						case "timer":
							i.Plan.Access.LocalExpirySHA256 = policy
						case "SSH":
							i.Plan.Access.SSHSHA256 = policy
						case "HA":
							i.Plan.Access.HASHA256 = policy
						case "console":
							i.Plan.Access.ConsoleRecoverySHA256 = policy
						case "policy":
							i.CurrentUnrelatedSHA256 = i.Plan.AfterSHA256
						case "access":
							i.AccessPreserved = false
						case "stale":
							i.ObservedAt--
						case "state":
							i.StateSHA256 = i.Plan.BeforeSHA256
						}
					}
					return i, now, err
				})
				if calls != 2 || err != ErrProjection || !reflect.DeepEqual(report, EffectReview{}) {
					t.Fatal("changed network inspection released evidence", calls, err)
				}
			})
		}
	}
}

func TestUnverifiedExpiryRequiresBothRedactedCapsules(t *testing.T) {
	for _, change := range []string{"missing prefix", "missing successor", "one file", "late prefix", "prefix commitments",
		"successor commitments", "prefix head", "successor head", "missing application", "repinned expiry", "extra pin",
		"absent append", "extra append", "torn log", "revoked", "trust deadline", "lost custody", "late capsule pin"} {
		t.Run(change, func(t *testing.T) {
			c := unverifiedExpiryFixture(t, Isolate, true, true)
			next := c.signed.next
			switch change {
			case "missing prefix":
				c.prefix = nil
			case "missing successor":
				c.capsule = nil
			case "one file":
				c.capsule = c.prefix
				c.pins.CapsuleSHA256 = c.reviewer.CapsuleSHA256
			case "late prefix", "prefix commitments":
				at := c.prior.at
				if change == "late prefix" {
					at = next.at + 1
				}
				raw := c.signed.sign(t, c.prior, at, change == "late prefix")
				c.prefix, c.reviewer.CapsuleSHA256 = receivedFixture(t, raw), fingerprint(raw)
			case "successor commitments":
				raw := c.signed.sign(t, next, next.at, false)
				c.capsule, c.pins.CapsuleSHA256 = receivedFixture(t, raw), fingerprint(raw)
			case "prefix head":
				c.reviewer.HeadSHA256 = next.head
			case "successor head":
				c.pins.HeadSHA256 = c.prior.head
			case "missing application":
				c.files = c.files[1:]
				c.pins.InspectionSHA256 = [5]string{c.pins.InspectionSHA256[1]}
			case "repinned expiry":
				data, _, ok := readPrivateEvidence(c.files[1], maxOutcomeBytes)
				other := bytes.ReplaceAll(data, []byte(next.plan.BeforeSHA256), []byte(next.plan.AfterSHA256))
				if !ok || bytes.Equal(data, other) {
					t.Fatal("invalid measurement fixture")
				}
				c.files[1], c.pins.InspectionSHA256[1] = receivedFixture(t, other), fingerprint(other)
			case "extra pin":
				c.pins.InspectionSHA256[2] = next.head
			case "extra append":
				if _, err := Record(c.view.Directory, next, observe(next, RollbackStarted)); err != nil {
					t.Fatal("failed to append another observation", err)
				}
			case "absent append", "torn log":
				root, err := os.OpenRoot(c.view.Directory.Name())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = root.Close() }()
				data, err := root.ReadFile(slot(next.plan))
				if err != nil || len(data) == 0 {
					t.Fatal("missing history", err)
				}
				end := len(data) - 1
				if change == "absent append" {
					end = bytes.LastIndexByte(data[:end], '\n') + 1
				}
				if end == 0 || root.WriteFile(slot(next.plan), data[:end], 0600) != nil {
					t.Fatal("failed to prepare incomplete history")
				}
				if change == "absent append" {
					if r, err := Recover(c.view.Directory, c.prior.plan, c.prior.approvalHash, c.prior.head); err != nil || r != c.prior {
						t.Fatal("missing exact prefix", err)
					}
				}
			case "revoked":
				c.reviewer.Trust.Snapshot.Status = capsule.Revoked
			}
			calls := 0
			got, err := c.compare(func() (EffectInspection, time.Time, error) {
				calls++
				check, now, err := c.measure()
				if calls == 2 {
					switch change {
					case "trust deadline":
						check.ObservedAt = c.reviewer.Trust.Snapshot.FreshUntil
						now = time.Unix(check.ObservedAt, 0)
					case "lost custody":
						interruptCustody(t, c.source)
					case "late capsule pin":
						check.CapsuleSHA256 = c.reviewer.CapsuleSHA256
					}
				}
				return check, now, err
			})
			if err != ErrProjection || !reflect.DeepEqual(got, EffectReview{}) {
				t.Fatal("unbound transfer released evidence", err)
			}
			if (change == "trust deadline" || change == "lost custody" || change == "late capsule pin") && calls != 2 {
				t.Fatal("missed the final inspection")
			}
		})
	}
}

// Owner-controlled perturbations test the reader's refusal and recovery,
// without claiming that a different UID can alter a protected directory.
func TestUnverifiedExpiryRechecksPrivateFilesAtCustodyClosure(t *testing.T) {
	for index, name := range []string{"prefix", "successor", "application", "expiry"} {
		for _, operation := range []string{"alias", "group read"} {
			t.Run(name+"/"+operation, func(t *testing.T) {
				c := unverifiedExpiryFixture(t, Block, true, false)
				before, err := c.compare(c.measure)
				if err != nil {
					t.Fatal(err)
				}
				f := []*os.File{c.prefix, c.capsule, c.files[0], c.files[1]}[index]
				raw, _, ok := readPrivateEvidence(f, maxOutcomeBytes)
				if !ok {
					t.Fatal("missing private input")
				}
				alias := filepath.Join(t.TempDir(), "alias")
				original := c.source.Custody
				calls, changed := 0, false
				c.source.Custody = custodyRefresh{original, func() {
					if calls != 2 || changed {
						return
					}
					changed = true
					if operation == "alias" {
						if err := os.Link(f.Name(), alias); err != nil {
							t.Fatal(err)
						}
					} else if err := f.Chmod(0640); err != nil { // #nosec G302 -- [0640] This mode adds group read during the final custody check so the expiry comparison must withhold its report.
						t.Fatal(err)
					}
				}}
				report, err := c.compare(func() (EffectInspection, time.Time, error) {
					calls++
					return c.measure()
				})
				if err != ErrProjection || !changed || !reflect.DeepEqual(report, EffectReview{}) {
					t.Fatal("changed custody released evidence", err)
				}
				c.source.Custody = original
				if operation == "alias" {
					a, err := os.Stat(alias)
					b, statErr := f.Stat()
					if err != nil || statErr != nil || !os.SameFile(a, b) || os.Remove(alias) != nil {
						t.Fatal("alias control failed", err, statErr)
					}
				} else if info, err := f.Stat(); err != nil || info.Mode().Perm() != 0640 || f.Chmod(0600) != nil {
					t.Fatal("group read control failed", err)
				}
				after, _, ok := readPrivateEvidence(f, maxOutcomeBytes)
				again, err := c.compare(c.measure)
				if !ok || !bytes.Equal(raw, after) || err != nil || !reflect.DeepEqual(before, again) {
					t.Fatal("private recovery changed evidence or assessment", err)
				}
			})
		}
	}
}
