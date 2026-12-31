package response

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"syswarden-core/capsule"
)

const testStart int64 = 1800000000

func attempt(t *testing.T, kind string) Request {
	t.Helper()
	return signedAttempt(t, playbookFixture(kind, testStart))
}

func signedAttempt(t *testing.T, plan Plan) Request {
	t.Helper()
	doc, sig, trust := signPlanFixture(t, plan)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := Approval{fingerprint(doc), "reviewer", "operator", 5, testStart + 5, testStart}
	message, err := a.Message()
	if err != nil {
		t.Fatal(err)
	}
	return Request{doc, sig, trust, a, ed25519.Sign(priv, message),
		Grant{a.ApproverID, a.ExecutorID, a.Generation, pub, testStart, testStart + 3600, true, false},
		Inspection{a.PlanSHA256, plan.BeforeSHA256, plan.PreconditionsSHA256, plan.OwnershipSHA256, a.ExecutorID, testStart + 10, testStart + 1, true, plan.Kind != Quarantine}}
}

func privateDir(t *testing.T, path string) *os.File {
	t.Helper()
	if path == "" {
		dir, err := os.MkdirTemp(t.TempDir(), "ledger-")
		if err != nil {
			t.Fatal(err)
		}
		path = dir
	}
	base, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	d, e := base.Open(".")
	if err := base.Close(); err != nil {
		t.Fatal(err)
	}
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func observe(r Receipt, kind Event) Observation {
	p := r.plan
	state := p.AfterSHA256
	at := r.at + 1
	if kind == RolledBack {
		state = p.BeforeSHA256
	}
	if kind == Expired {
		at = p.EffectExpiresAt
	}
	return Observation{0, kind, at, r.planHash, r.head, state, fingerprint([]byte(kind)), p.OwnershipSHA256, true}
}

func beginFixture(t *testing.T, d *os.File, kind string) Receipt {
	t.Helper()
	r, err := Begin(d, attempt(t, kind), testStart+10)
	if err != nil || r.State() != "pending" {
		t.Fatal("intent refused", err)
	}
	return r
}

func TestPlaybookAdmissionSeparatesSafeguards(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			p := playbookFixture(kind, testStart)
			a, f := &p.Access, &p.Artifact
			pins := []*string{&a.SSHSHA256, &a.ConsoleRecoverySHA256, &a.HASHA256, &a.ExclusionsSHA256, &a.LocalExpirySHA256}
			if kind == Quarantine {
				pins = []*string{&f.BaselineSHA256, &f.ContentSHA256, &f.MetadataSHA256, &f.EvidenceSHA256}
			}
			for i, pin := range pins {
				for _, earlier := range pins[:i] {
					// Matching baseline and modified bytes already fail target validation.
					if kind == Quarantine && i == 1 {
						continue
					}
					original := *pin
					*pin = *earlier
					target, err := p.TargetDigest()
					if err != nil {
						t.Fatal(err)
					}
					p.Scope.TargetSHA256 = target
					q := signedAttempt(t, p)
					d := privateDir(t, "")
					at := q.Inspection.ObservedAt
					if preview, err := PreviewPlan(p); preview != (Preview{}) || !errors.Is(err, ErrInvalidPlan) {
						t.Fatal("reused safeguard received a preview", err)
					}
					if got, err := Begin(d, q, at); got != (Receipt{}) || !errors.Is(err, ErrApproval) {
						t.Fatal("signed reuse received an intent", err)
					}
					if entries, err := d.ReadDir(-1); err != nil || len(entries) != 0 {
						t.Fatal("refusal created a record", err)
					}
					// Independently retained v1 records still support historical review.
					base, err := q.authorize(at)
					if err != nil {
						t.Fatal(err)
					}
					first := base.intent(at)
					historical, err := accessLog(d, base, &first, nil)
					if err != nil {
						t.Fatal(err)
					}
					got, err := RecoverReviewed(d, q, historical.ApprovalDigest(), historical.Head(), at)
					historical.reviewOnly = true
					if err != nil || got != historical {
						t.Fatal("historical comparison failed", err)
					}
					*pin = original
				}
			}
			beginFixture(t, privateDir(t, ""), kind)
		})
	}
}

func TestPlaybookAdmissionRequiresIndependentProcedures(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			original := playbookFixture(kind, testStart)
			pins := []string{original.PolicySHA256, original.CatalogSHA256, original.IncidentSHA256,
				original.Scope.TargetSHA256, original.OwnershipSHA256, original.PreconditionsSHA256,
				original.BeforeSHA256, original.AfterSHA256}
			if kind == Quarantine {
				f := original.Artifact
				pins = append(pins, f.BaselineSHA256, f.ContentSHA256, f.MetadataSHA256, f.EvidenceSHA256)
			} else {
				a := original.Access
				pins = append(pins, a.SSHSHA256, a.ConsoleRecoverySHA256, a.HASHA256, a.ExclusionsSHA256, a.LocalExpirySHA256)
			}
			for _, pin := range append(pins, original.VerificationSHA256, original.RollbackSHA256) {
				for _, undo := range []bool{false, true} {
					p := original
					if undo {
						p.RollbackSHA256 = pin
					} else {
						p.VerificationSHA256 = pin
					}
					if p == original {
						continue
					}
					q := signedAttempt(t, p)
					d := privateDir(t, "")
					at := q.Inspection.ObservedAt
					if preview, err := PreviewPlan(p); preview != (Preview{}) || !errors.Is(err, ErrInvalidPlan) {
						t.Fatal("reused procedure received a preview", err)
					}
					if got, err := Begin(d, q, at); got != (Receipt{}) || !errors.Is(err, ErrApproval) {
						t.Fatal("reused procedure received an intent", err)
					}
					if entries, err := d.ReadDir(-1); err != nil || len(entries) != 0 {
						t.Fatal("refusal created a record", err)
					}
					if _, err := q.authorize(at); err != nil {
						t.Fatal("historical signed request could no longer be replayed", err)
					}
				}
			}
			beginFixture(t, privateDir(t, ""), kind)
		})
	}
}

func TestApprovedRecoveryAtEachBoundary(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			d := privateDir(t, "")
			q := attempt(t, kind)
			r, err := Begin(d, q, testStart+10)
			if err != nil {
				t.Fatal(err)
			}
			path := d.Name()
			if duplicate, err := Begin(d, q, testStart+10); !errors.Is(err, ErrHistory) || duplicate.Head() != "" {
				t.Fatal("duplicate intent")
			}
			events := []Event{Applied, Verified}
			if kind != Quarantine {
				events = append(events, Expired, RollbackStarted, RolledBack)
			}
			for i := 0; ; i++ {
				fresh := privateDir(t, path)
				got, err := Recover(fresh, r.plan, r.ApprovalDigest(), r.Head())
				if err != nil || got != r {
					t.Fatal("reopen", i, err)
				}
				for _, redact := range []bool{false, true} {
					e, err := got.Evidence(redact)
					if err != nil || e.InputSHA256 != r.Head() || e.State != r.State() || e.ApprovalSHA256 != r.ApprovalDigest() {
						t.Fatal("capsule projection changed history", err)
					}
					if i == 0 && e.Observation.Status != capsule.Missing {
						t.Fatal("intent invented an observation")
					}
					if i > 0 && redact && (e.Observation.Status != capsule.Redacted || e.Observation.EvidenceSHA256 != "") {
						t.Fatal("disclosure")
					}
					if r.phase == RolledBack && !redact && e.RollbackResult.StateSHA256 != r.plan.BeforeSHA256 {
						t.Fatal("rollback proof")
					}
				}
				if i == len(events) {
					break
				}
				step := observe(r, events[i])
				next, err := Record(fresh, r, step)
				if err != nil || next.Head() == r.Head() {
					t.Fatal("record", events[i], err)
				}
				if _, err := Record(fresh, r, step); !errors.Is(err, ErrHistory) {
					t.Fatal("stale receipt")
				}
				if _, err := Recover(fresh, r.plan, r.approvalHash, r.head); !errors.Is(err, ErrHistory) {
					t.Fatal("stale external anchor")
				}
				r = next
			}
			if _, err := Record(d, r, observe(r, RollbackStarted)); err == nil {
				t.Fatal("blind replay or quarantine restore")
			}
		})
	}
}

func TestApprovalFailuresLeaveNoIntent(t *testing.T) {
	for name, change := range map[string]func(*Request){
		"revoked":            func(q *Request) { q.Grant.Revoked = true },
		"disabled":           func(q *Request) { q.Grant.Enabled = false },
		"wrong preview":      func(q *Request) { q.Document[3] ^= 1 },
		"expired trust":      func(q *Request) { q.Grant.ValidUntil = testStart + 10 },
		"reused signer":      func(q *Request) { q.Grant.PublicKey = q.Trust.PublicKey },
		"wrong approver":     func(q *Request) { q.Approval.ApproverID = q.Trust.Expected.InitiatorID },
		"bad signature":      func(q *Request) { q.ApprovalSignature[0] ^= 1 },
		"wrong generation":   func(q *Request) { q.Grant.Generation++ },
		"wrong executor":     func(q *Request) { q.Inspection.ExecutorID = "different" },
		"stale MFA":          func(q *Request) { q.Inspection.ExecutorMFAAt = testStart - 300 },
		"unsafe access":      func(q *Request) { q.Inspection.AccessPreserved = false },
		"expiry unavailable": func(q *Request) { q.Inspection.LocalExpiryArmed = false },
		"stale inspection":   func(q *Request) { q.Inspection.ObservedAt-- },
		"changed object":     func(q *Request) { q.Inspection.StateSHA256 = q.Trust.Expected.AfterSHA256 },
		"wrong owner":        func(q *Request) { q.Inspection.OwnershipSHA256 = fingerprint(nil) },
		"changed conditions": func(q *Request) { q.Inspection.PreconditionsSHA256 = fingerprint(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			d := privateDir(t, "")
			q := attempt(t, Isolate)
			change(&q)
			if _, err := Begin(d, q, testStart+10); !errors.Is(err, ErrApproval) {
				t.Fatal("approval accepted", err)
			}
			if items, e := d.ReadDir(-1); e != nil || len(items) != 0 {
				t.Fatal("refusal wrote an intent")
			}
		})
	}
}

func TestFailedOrUncertainResponse(t *testing.T) {
	for _, failure := range []Event{Partial, Failed} {
		d := privateDir(t, "")
		r := beginFixture(t, d, Block)
		for _, event := range []Event{Verified, Expired, Applied, RollbackStarted} {
			o := observe(r, event)
			if event == Expired {
				o.At--
			}
			if event == Applied {
				o.AccessPreserved = false
			}
			if _, err := Record(d, r, o); !errors.Is(err, ErrTransition) {
				t.Fatal("invalid transition", event, err)
			}
		}
		r, err := Record(d, r, observe(r, failure))
		if err != nil || r.State() != string(failure) {
			t.Fatal(err)
		}
		if _, err := Record(d, r, observe(r, Verified)); err == nil {
			t.Fatal("uncertainty presented as success")
		}
		if failure == Failed {
			continue
		}
		o := observe(r, RollbackStarted)
		o.StateSHA256 = fingerprint([]byte("replacement"))
		if _, err := Record(d, r, o); err == nil {
			t.Fatal("rollback over replacement")
		}
		r, err = Record(d, r, observe(r, RollbackStarted))
		if err != nil || r.State() != "partial" {
			t.Fatal(err)
		}
		o = observe(r, RolledBack)
		o.OwnershipSHA256 = fingerprint(nil)
		if _, err := Record(d, r, o); err == nil {
			t.Fatal("rollback over new owner")
		}
		r, err = Record(d, r, observe(r, Failed))
		if err != nil || r.State() != "failed" {
			t.Fatal("rollback failure", err)
		}
		e, err := r.Evidence(false)
		if err != nil || e.RollbackResult.Status != capsule.Missing {
			t.Fatal("invented rollback proof", err)
		}
	}
}

func TestResponseLedgerRejectsAlteration(t *testing.T) {
	for _, change := range []string{"short", "appended", "altered", "linked", "permissions", "foreign"} {
		t.Run(change, func(t *testing.T) {
			d := privateDir(t, "")
			r := beginFixture(t, d, Block)
			f, err := os.OpenRoot(d.Name())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			name := slot(r.plan)
			data, err := f.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "short":
				err = f.WriteFile(name, data[:len(data)-1], 0600)
			case "appended":
				err = f.WriteFile(name, append(data, data...), 0600)
			case "altered":
				data[10] ^= 1
				err = f.WriteFile(name, data, 0600)
			case "linked":
				err = f.Link(name, "other")
			case "permissions":
				err = f.Chmod(name, 0644) // #nosec G302 -- [0644] This mode makes the response ledger readable by other users so recovery must reject the permission change.
			case "foreign":
				r.approvalHash = strings.Repeat("a", 64)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Recover(d, r.plan, r.approvalHash, r.head); !errors.Is(err, ErrHistory) {
				t.Fatal("invalid journal accepted", err)
			}
		})
	}
}

func TestConcurrentIntentAdmitsOnlyOne(t *testing.T) {
	d := privateDir(t, "")
	q := attempt(t, Isolate)
	results := make(chan error, 2)
	var group sync.WaitGroup
	for range 2 {
		group.Go(func() { _, e := Begin(d, q, testStart+10); results <- e })
	}
	group.Wait()
	close(results)
	passed := 0
	for err := range results {
		if err == nil {
			passed++
		} else if !errors.Is(err, ErrHistory) {
			t.Fatal(err)
		}
	}
	if passed != 1 {
		t.Fatal("unexpected intent count", passed)
	}
}
