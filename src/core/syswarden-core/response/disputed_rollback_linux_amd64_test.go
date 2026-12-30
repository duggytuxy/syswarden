//go:build linux && amd64

package response

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-core/capsule"
)

func (c *unverifiedAppendCase) disputedIntent(current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	return c.reviewer.ReviewDisputedRollbackIntent(c.view.Directory, c.prefix, c.capsule, c.view.Basis, c.files, c.source, current)
}

func TestDisputedRollbackIntentAfterVerifiedApplication(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		for _, events := range [][]Event{{Applied, Verified}, {Applied, Verified, Expired}} {
			t.Run(kind+"/"+string(events[len(events)-1]), func(t *testing.T) {
				c := newOutcomeCase(t, kind, events...)
				prior, policy := c.view.Selection.History, c.pins.UnrelatedSHA256
				o, raw, err := prior.PrepareOutcome(policy, outcomeInspection(prior, RollbackStarted, policy))
				if err != nil {
					t.Fatal(err)
				}
				s := signedInspectionProposal(t, c, o, raw)
				// Independently signed expectations cannot supply a missing write.
				got, err := s.disputedIntent(s.measure)
				requireNoRollbackReview(t, got, err)
				syncs := 0
				ops := logPersistence{write: unix.Write, sync: func(fd int) error {
					if err := unix.Fsync(fd); err != nil {
						t.Fatal(err)
					}
					syncs++
					if syncs == 2 {
						return unix.EIO
					}
					return nil
				}}
				if r, err := ops.access(c.view.Directory, prior, &o, nil); r != (Receipt{}) || syncs != 2 || !errors.Is(err, ErrCommitUncertain) {
					t.Fatal("missing simulated acknowledgement loss", err)
				}
				s.reopenAfterAppend(t)
				expiry := ""
				if prior.phase == Expired {
					expiry = "effect_present"
				}
				for state, pin := range map[string]string{"original_state": prior.plan.BeforeSHA256, "effect_present": prior.plan.AfterSHA256} {
					calls := 0
					got, err = s.disputedIntent(func() (EffectInspection, time.Time, error) {
						i, at, err := s.measure()
						i.StateSHA256 = pin
						calls++
						return i, at, err
					})
					if err != nil || calls != 2 || got.History != "partial" || got.ObservedState != state ||
						!slices.Equal(got.Timeline, s.timeline) || got.ExpiryInspectionState != expiry ||
						!got.Evidence.Authentic || got.Evidence.Complete || got.Evidence.RollbackResult != capsule.Missing {
						t.Fatal("disputed rollback intent lost chronology or implied completion", err)
					}
					if b, err := json.Marshal(got); err != nil || string(b) != "{}" {
						t.Fatal("released private review")
					}
				}
				got, err = s.inspectIntent(s.measure)
				requireNoRollbackReview(t, got, err)
				calls := 0
				got, err = s.disputedIntent(func() (EffectInspection, time.Time, error) {
					calls++
					i, at, err := s.measure()
					if calls == 2 {
						i.CurrentUnrelatedSHA256 = prior.plan.AfterSHA256
					}
					return i, at, err
				})
				requireNoRollbackReview(t, got, err)
				if calls != 2 {
					t.Fatal("missing late policy comparison")
				}
				next := s.signed.next
				if recovered, err := Recover(c.view.Directory, next.plan, next.approvalHash, next.head); err != nil || recovered != next {
					t.Fatal("comparison changed the history", err)
				}
				if _, err := Record(c.view.Directory, next, observe(next, RolledBack)); err != nil {
					t.Fatal(err)
				}
				got, err = s.disputedIntent(s.measure)
				requireNoRollbackReview(t, got, err)
			})
		}
		unverified := unverifiedRollbackFixture(t, kind, Applied, Partial)
		got, err := unverified.disputedIntent(unverified.measure)
		requireNoRollbackReview(t, got, err)
	}
}
