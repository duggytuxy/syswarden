package response

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"syswarden-core/capsule"
)

func refuseReusedEvidence(t *testing.T, dir *os.File, previous Receipt, next Observation, pins ...string) {
	t.Helper()
	for _, pin := range pins {
		next.EvidenceSHA256 = pin
		if state, err := InspectAcknowledgement(dir, previous, next, next.At); !errors.Is(err, ErrTransition) || state != "" {
			t.Fatal("acknowledgement check allowed reused evidence", next.Event, err)
		}
		if got, err := Record(dir, previous, next); !errors.Is(err, ErrTransition) || got != (Receipt{}) {
			t.Fatal("accepted reused evidence", next.Event, err)
		}
	}
}

func TestResponseObservationEvidenceCannotBeReused(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			d := privateDir(t, "")
			r := beginFixture(t, d, kind)
			prior := []string{r.ApprovalDigest(), r.PlanDigest(), r.plan.IncidentSHA256, r.plan.AfterSHA256, r.plan.VerificationSHA256}
			events := []Event{Applied, Verified}
			if kind == Quarantine {
				prior = append(prior, r.plan.Artifact.EvidenceSHA256)
			} else {
				prior = append(prior, r.plan.Access.LocalExpirySHA256)
				events = append(events, Expired, RollbackStarted, RolledBack)
			}
			for _, event := range events {
				reopened := privateDir(t, d.Name())
				previous, err := Recover(reopened, r.plan, r.ApprovalDigest(), r.Head())
				if err != nil || previous != r {
					t.Fatal("restart changed history", err)
				}
				next := observe(previous, event)
				prior = append(prior, previous.Head())
				refuseReusedEvidence(t, reopened, previous, next, prior...)
				r, err = Record(reopened, previous, next)
				if err != nil {
					t.Fatal("fresh observation failed after refusals", event, err)
				}
				prior = append(prior, next.EvidenceSHA256)
			}
		})
	}
}

func TestResponseObservationRejectsUnplannedStateAsEvidence(t *testing.T) {
	for _, event := range []Event{Partial, Failed, Expired} {
		t.Run(string(event), func(t *testing.T) {
			d := privateDir(t, "")
			pending := beginFixture(t, d, Isolate)
			observed := observe(pending, event)
			observed.StateSHA256 = fingerprint([]byte("unexpected state"))
			observed.OwnershipSHA256 = fingerprint([]byte("different owner"))
			observed.AccessPreserved = false
			refuseReusedEvidence(t, d, pending, observed, observed.StateSHA256, observed.OwnershipSHA256)
			r, err := Record(d, pending, observed)
			if err != nil || r.observed != observed {
				t.Fatal("independent evidence lost the unexpected observation", err)
			}
			if event == Failed {
				return
			}
			// A later inspection reestablishes the exact owned effect and
			// access. The earlier mismatch cannot stand in for either check.
			for _, step := range []Event{RollbackStarted, RolledBack} {
				fresh := privateDir(t, d.Name())
				previous, err := Recover(fresh, r.plan, r.ApprovalDigest(), r.Head())
				if err != nil || previous != r {
					t.Fatal("restart changed observation history", err)
				}
				next := observe(previous, step)
				refuseReusedEvidence(t, fresh, previous, next, observed.StateSHA256, observed.OwnershipSHA256)
				r, err = Record(fresh, previous, next)
				if err != nil {
					t.Fatal("fresh rollback evidence refused", step, err)
				}
			}
		})
	}
}

func offlineAttempt(t *testing.T, kind string, events ...Event) (OfflineReview, Receipt, []byte, ed25519.PrivateKey) {
	t.Helper()
	d := privateDir(t, "")
	q := attempt(t, kind)
	r, err := Begin(d, q, q.Inspection.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		r, err = Record(d, r, observe(r, event))
		if err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(d.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	history, err := root.ReadFile(slot(r.plan))
	if err != nil {
		t.Fatal(err)
	}
	e, err := r.Evidence(true)
	if err != nil {
		t.Fatal(err)
	}
	trust, key := reviewSigningTrust(t, e, r.at+10)
	return OfflineReview{Request: q, Trust: trust, ApprovalSHA256: r.ApprovalDigest(), HeadSHA256: r.Head()}, r, history, key
}

func signOffline(t *testing.T, v *OfflineReview, key ed25519.PrivateKey, e capsule.Evidence, at int64) []byte {
	t.Helper()
	raw, err := capsule.Sign(e, v.Trust, at, key)
	if err != nil {
		t.Fatal(err)
	}
	v.CapsuleSHA256 = fingerprint(raw)
	return raw
}

func TestOfflineReviewRedactedHistory(t *testing.T) {
	for _, tc := range []struct {
		kind                  string
		events                []Event
		observation, rollback capsule.Status
	}{
		{Block, nil, capsule.Missing, capsule.NotApplicable},
		{Quarantine, []Event{Applied}, capsule.Redacted, capsule.NotApplicable},
		{Quarantine, []Event{Applied, Verified}, capsule.Redacted, capsule.NotApplicable},
		{Isolate, []Event{Partial}, capsule.Redacted, capsule.NotApplicable},
		{Block, []Event{Expired}, capsule.Redacted, capsule.NotApplicable},
		{Isolate, []Event{Applied, RollbackStarted}, capsule.Redacted, capsule.Missing},
		{Isolate, []Event{Applied, RollbackStarted, Failed}, capsule.Redacted, capsule.Missing},
		{Block, []Event{Applied, Verified, Expired, RollbackStarted, RolledBack}, capsule.Redacted, capsule.Redacted},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			v, r, history, key := offlineAttempt(t, tc.kind, tc.events...)
			e, err := r.Evidence(true)
			if err != nil {
				t.Fatal(err)
			}
			raw := signOffline(t, &v, key, e, r.at)
			before := bytes.Clone(history)
			report, err := v.VerifyRedacted(history, raw, r.at)
			if err != nil || !report.Authentic || report.Complete || report.SignedAt != r.at ||
				report.Observation != tc.observation || report.RollbackResult != tc.rollback ||
				report.ApprovalExpired != (r.at >= r.deadline) || report.EffectExpired != (e.EffectExpiresAt != 0 && r.at >= e.EffectExpiresAt) ||
				!bytes.Equal(before, history) || fingerprint(raw) != v.CapsuleSHA256 {
				t.Fatal("incorrect redacted history", r.State(), err)
			}
			if doc, err := json.Marshal(v); err != nil || string(doc) != "{}" {
				t.Fatal("offline verifier disclosed private inputs")
			}
			for _, secret := range [][]byte{key.Seed(), key, []byte(r.plan.Scope.TargetRef), []byte(r.plan.Artifact.ObjectID),
				[]byte(r.plan.Address), []byte(r.observed.EvidenceSHA256), []byte(r.rollback.EvidenceSHA256)} {
				if len(secret) != 0 && bytes.Contains(raw, secret) {
					t.Fatal("private evidence in redacted capsule")
				}
			}
		})
	}
}

func refuseOffline(t *testing.T, v OfflineReview, history, raw []byte, now int64) {
	t.Helper()
	if report, err := v.VerifyRedacted(history, raw, now); err != ErrProjection || report != (capsule.Report{}) {
		t.Fatal("unverified offline history released a report", err)
	}
}

func TestOfflineReviewRejectsMismatchedInputs(t *testing.T) {
	v, r, history, key := offlineAttempt(t, Quarantine, Applied, Verified)
	e, err := r.Evidence(true)
	if err != nil {
		t.Fatal(err)
	}
	raw := signOffline(t, &v, key, e, r.at)
	refuseOffline(t, v, history, raw, v.Trust.Snapshot.FreshUntil)
	refuseOffline(t, v, history, raw, r.at-1)
	for _, invalid := range [][]byte{nil, history[:len(history)-1], append([]byte(" "), history...), make([]byte, maxHistory+1)} {
		refuseOffline(t, v, invalid, raw, r.at)
	}
	for name, change := range map[string]func(*OfflineReview){
		"head":           func(v *OfflineReview) { v.HeadSHA256 = r.observed.PreviousSHA256 },
		"approval":       func(v *OfflineReview) { v.ApprovalSHA256 = r.Head() },
		"capsule":        func(v *OfflineReview) { v.CapsuleSHA256 = "" },
		"revocation":     func(v *OfflineReview) { v.Request.Grant.Revoked = true },
		"inspection":     func(v *OfflineReview) { v.Request.Inspection.ObservedAt++ },
		"grant deadline": func(v *OfflineReview) { v.Request.Grant.ValidUntil = testStart + 25 },
		"signature":      func(v *OfflineReview) { v.Request.PlanSignature = nil },
		"replacement":    func(v *OfflineReview) { v.Request.Trust.Expected.Artifact.ObjectID = "another" },
		"incident":       func(v *OfflineReview) { v.Request.Trust.Expected.IncidentSHA256 = r.Head() },
	} {
		t.Run(name, func(t *testing.T) {
			other := v
			change(&other)
			refuseOffline(t, other, history, raw, r.at)
		})
	}
	early := signOffline(t, &v, key, e, r.at-1)
	refuseOffline(t, v, history, early, r.at)
	disclosed, err := r.Evidence(false)
	if err != nil {
		t.Fatal(err)
	}
	full := signOffline(t, &v, key, disclosed, r.at)
	refuseOffline(t, v, history, full, r.at)
}

func TestOfflineReviewRejectsReusedEvidenceWithMatchingPins(t *testing.T) {
	v, r, history, key := offlineAttempt(t, Block, Applied, Verified, Expired, RollbackStarted, RolledBack)
	// Rebuild the last record and sign the corresponding redacted projection.
	// The signer and every pin agree. Only full replay exposes the stale proof.
	last := r.rollback
	last.EvidenceSHA256 = fingerprint([]byte(Applied))
	line, err := json.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	cut := bytes.LastIndexByte(history[:len(history)-1], '\n') + 1
	altered := append(append(bytes.Clone(history[:cut]), line...), '\n')
	v.HeadSHA256 = fingerprint(append([]byte("syswarden.response-record.v1\x00"), line...))
	e, err := r.Evidence(true)
	if err != nil {
		t.Fatal(err)
	}
	e.InputSHA256 = v.HeadSHA256
	raw := signOffline(t, &v, key, e, r.at)
	if report, err := capsule.Verify(raw, e, v.Trust, r.at); err != nil || !report.Authentic {
		t.Fatal("expected a valid signature over a stale claim", err)
	}
	refuseOffline(t, v, altered, raw, r.at)
}

func TestOfflineReviewRejectsInventedRollbackObservation(t *testing.T) {
	v, r, history, key := offlineAttempt(t, Isolate, Applied, RollbackStarted, Failed)
	e, err := r.Evidence(true)
	if err != nil || e.RollbackResult.Status != capsule.Missing {
		t.Fatal("expected an unconfirmed rollback", err)
	}
	// A signer cannot turn a missing confirmation into a withheld one.
	e.RollbackResult.Status = capsule.Redacted
	if data, err := capsule.Sign(e, v.Trust, r.at, key); !errors.Is(err, capsule.ErrEvidence) || data != nil {
		t.Fatal("signed an invented result for a failed rollback", err)
	}

	// An internally consistent signed claim must still fail when the
	// independent receipt history ends in failure instead of completion.
	e.State = string(RolledBack)
	raw := signOffline(t, &v, key, e, r.at)
	if report, err := capsule.Verify(raw, e, v.Trust, r.at); err != nil || !report.Authentic || report.RollbackResult != capsule.Redacted {
		t.Fatal("expected an authentic rollback claim", err)
	}
	refuseOffline(t, v, history, raw, r.at)
}
