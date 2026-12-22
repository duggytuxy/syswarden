package response

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"syswarden-core/capsule"
)

func checkpoint(t *testing.T, review OfflineReview, key ed25519.PrivateKey, r Receipt, history []byte, at int64) PriorCheckpoint {
	t.Helper()
	e, err := r.Evidence(true)
	if err != nil {
		t.Fatal(err)
	}
	signed := signOffline(t, &review, key, e, at)
	return PriorCheckpoint{bytes.Clone(history), signed, r.Head(), review.CapsuleSHA256}
}

func appendReview(t *testing.T, r Receipt, history []byte, events ...Event) (Receipt, []byte) {
	t.Helper()
	log := bytes.Clone(history)
	for _, event := range events {
		next, frame, err := advance(r, observe(r, event))
		if err != nil {
			t.Fatal(err)
		}
		log = append(log, frame...)
		r = next
	}
	return r, log
}

func TestOfflineProgressAfterInterruption(t *testing.T) {
	for _, tc := range []struct {
		kind   string
		events []Event
	}{
		{Block, []Event{Applied, Verified, Expired, RollbackStarted, RolledBack}},
		{Isolate, []Event{Partial, RollbackStarted, Failed}},
		{Quarantine, []Event{Applied, Verified}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			v, r, log, _ := offlineAttempt(t, tc.kind)
			last, history := appendReview(t, r, log, tc.events...)
			e, err := last.Evidence(true)
			if err != nil {
				t.Fatal(err)
			}
			trust, key := reviewSigningTrust(t, e, last.at+10)
			v.Trust, v.HeadSHA256 = trust, last.Head()
			raw := signOffline(t, &v, key, e, last.at)
			want, err := v.VerifyRedacted(history, raw, last.at)
			if err != nil || want.Complete || !want.Authentic {
				t.Fatal("invalid current history", err)
			}
			for _, event := range tc.events {
				prior := checkpoint(t, v, key, r, log, r.at)
				got, err := v.VerifyRedactedProgress(prior, history, raw, last.at)
				if err != nil || got != want || !bytes.Equal(prior.History, log) {
					t.Fatal("progress refused or changed", event, err)
				}
				if data, err := json.Marshal(prior); err != nil || string(data) != "{}" {
					t.Fatal("private checkpoint exposed")
				}
				r, log = appendReview(t, r, log, event)
			}
		})
	}
}

func TestOfflineProgressRequiresOrderedPrefix(t *testing.T) {
	v, pending, log, key := offlineAttempt(t, Block)
	prior := checkpoint(t, v, key, pending, log, pending.at)
	last, history := appendReview(t, pending, log, Applied, Verified)
	e, err := last.Evidence(true)
	if err != nil {
		t.Fatal(err)
	}
	v.HeadSHA256 = last.Head()
	raw := signOffline(t, &v, key, e, last.at+1)
	// Equal seconds are ordered by the verified chain, not by rounding.
	equal := checkpoint(t, v, key, pending, log, pending.at+1)
	if _, err := v.VerifyRedactedProgress(equal, history, raw, last.at+1); err != nil {
		t.Fatal("same-second append refused", err)
	}

	fork, different := appendReview(t, pending, log, Partial)
	for name, invalid := range map[string]PriorCheckpoint{
		"fork":                   checkpoint(t, v, key, fork, different, fork.at),
		"backdated first append": checkpoint(t, v, key, pending, log, last.at),
		"same history":           checkpoint(t, v, key, last, history, last.at),
	} {
		t.Run(name, func(t *testing.T) {
			other := v
			other.HeadSHA256, other.CapsuleSHA256 = invalid.HeadSHA256, invalid.CapsuleSHA256
			if _, err := other.VerifyRedacted(invalid.History, invalid.Capsule, last.at+1); err != nil {
				t.Fatal("fixture is not independently authentic", err)
			}
			refuseProgress(t, v, invalid, history, raw, last.at+1)
		})
	}
	for name, mutate := range map[string]func(*PriorCheckpoint){
		"torn":          func(p *PriorCheckpoint) { p.History = p.History[:len(p.History)-1] },
		"changed pin":   func(p *PriorCheckpoint) { p.CapsuleSHA256 = v.CapsuleSHA256 },
		"changed head":  func(p *PriorCheckpoint) { p.HeadSHA256 = fork.Head() },
		"substitution":  func(p *PriorCheckpoint) { p.Capsule = raw },
		"large capsule": func(p *PriorCheckpoint) { p.Capsule = make([]byte, capsule.MaxBytes+1) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := prior
			mutate(&bad)
			refuseProgress(t, v, bad, history, raw, last.at+1)
		})
	}
	refuseProgress(t, v, prior, history[:len(history)-1], raw, last.at+1)
	refuseProgress(t, v, prior, history, prior.Capsule, last.at+1)
	refuseProgress(t, v, prior, history, raw, v.Trust.Snapshot.FreshUntil)
	v.Request.Grant.Revoked = true
	refuseProgress(t, v, prior, history, raw, last.at+1)
}

func refuseProgress(t *testing.T, v OfflineReview, p PriorCheckpoint, history, raw []byte, at int64) {
	t.Helper()
	if got, err := v.VerifyRedactedProgress(p, history, raw, at); err != ErrProjection || got != (capsule.Report{}) {
		t.Fatal("unproven progress disclosed a report", err)
	}
}
