//go:build linux && amd64

package response

import (
	"encoding/json"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-core/capsule"
)

func (c *unverifiedAppendCase) disputedExpiry(current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	return c.reviewer.ReviewDisputedExpiry(c.view.Directory, c.prefix, c.capsule, c.view.Basis, c.files, c.source, current)
}

// Independently prepare the signed expectations before writing. Simulate a
// lost acknowledgement after directory sync or an incomplete final record.
func interruptedVerifiedExpiry(t *testing.T, kind string, original, torn bool) *unverifiedAppendCase {
	t.Helper()
	c := newOutcomeCase(t, kind, Applied, Verified)
	r := c.view.Selection.History
	check := outcomeInspection(r, Expired, c.pins.UnrelatedSHA256)
	check.At += 17
	if original {
		check.StateSHA256 = r.plan.BeforeSHA256
	}
	o, data, err := r.PrepareExpiry(c.pins.UnrelatedSHA256, check)
	if err != nil || len(data) == 0 || fingerprint(data) != o.EvidenceSHA256 {
		t.Fatal("missing deadline measurement", err)
	}
	s := signedInspectionProposal(t, c, o, data)
	// Two valid signatures cannot supply a missing append.
	got, err := s.disputedExpiry(s.measure)
	requireNoRollbackReview(t, got, err)
	writes, syncs := 0, 0
	ops := logPersistence{
		write: func(fd int, frame []byte) (int, error) {
			writes++
			if torn {
				frame = frame[:len(frame)-1]
			}
			return unix.Write(fd, frame)
		},
		sync: func(fd int) error {
			if err := unix.Fsync(fd); err != nil {
				t.Fatal(err)
			}
			syncs++
			if syncs == 2 {
				return unix.EIO
			}
			return nil
		},
	}
	receipt, err := ops.access(c.view.Directory, r, &o, nil)
	wantSyncs, cause := 2, error(unix.EIO)
	if torn {
		wantSyncs, cause = 0, io.ErrShortWrite
	}
	if receipt != (Receipt{}) || writes != 1 || syncs != wantSyncs || !errors.Is(err, cause) ||
		!errors.Is(err, ErrHistory) || !errors.Is(err, ErrCommitUncertain) {
		t.Fatal("lost persistence uncertainty", writes, syncs, err)
	}
	s.reopenAfterAppend(t)
	return s
}

func TestDisputedExpiryReconcilesOnlyCompleteVerifiedAppend(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		for _, original := range []bool{false, true} {
			torn := interruptedVerifiedExpiry(t, kind, original, true)
			got, err := torn.disputedExpiry(torn.measure)
			requireNoRollbackReview(t, got, err)

			s := interruptedVerifiedExpiry(t, kind, original, false)
			r := s.signed.next
			atExpiry, fresh := "effect_present", "original_state"
			if original {
				atExpiry, fresh = fresh, atExpiry
			}
			calls := 0
			got, err = s.disputedExpiry(func() (EffectInspection, time.Time, error) {
				check, now, err := s.measure()
				now = now.Add(time.Duration(calls) * time.Second)
				check.ObservedAt = now.Unix()
				calls++
				if !original {
					check.StateSHA256 = r.plan.BeforeSHA256
				}
				return check, now, err
			})
			if err != nil || calls != 2 || got.History != "expired" || got.Kind != kind ||
				!slices.Equal(got.Timeline, s.timeline) || got.EffectUntil != r.plan.EffectExpiresAt ||
				got.Timeline[3].At != got.EffectUntil+17 || got.ExpiryInspectionState != atExpiry ||
				got.ObservedState != fresh || got.ObservedAt != s.at.Unix()+1 ||
				!got.Evidence.Authentic || got.Evidence.Complete || !got.Evidence.EffectExpired ||
				!got.Evidence.ApprovalExpired || got.Evidence.RollbackResult != capsule.NotApplicable {
				t.Fatal("lost the original deadline, expiry inspection or current state", kind, original, err)
			}
			// Compare with the ordinary consumer using independent successor pins.
			ack, err := s.expiryReport()
			if err != nil || ack.Evidence != got.Evidence || !slices.Equal(ack.Timeline, got.Timeline) ||
				ack.ObservedState != atExpiry || !slices.Equal(ack.Explanation, got.Explanation) {
				t.Fatal("acknowledged expiry disagrees with disputed append review", err)
			}
			if raw, err := json.Marshal(got); err != nil || string(raw) != "{}" {
				t.Fatal("private comparison became an export")
			}
			s.refuse(t, s.authorize)
			got, err = s.compare(s.measure)
			requireNoRollbackReview(t, got, err)
			if recovered, err := Recover(s.view.Directory, r.plan, r.approvalHash, r.head); err != nil || recovered != r {
				t.Fatal("review changed the disputed log", err)
			}
			s.files[1], s.files[2] = s.files[2], s.files[1]
			got, err = s.disputedExpiry(s.measure)
			requireNoRollbackReview(t, got, err)
			s.files[1], s.files[2] = s.files[2], s.files[1]
			if !original {
				if _, err := Record(s.view.Directory, r, observe(r, RollbackStarted)); err != nil {
					t.Fatal("could not prepare a later append", err)
				}
				got, err = s.disputedExpiry(s.measure)
				requireNoRollbackReview(t, got, err)
			}
		}
	}
}

func TestNetworkExpiryBindsRecordedOwnerAndFreshAccessChecks(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		s := interruptedVerifiedExpiry(t, kind, true, false)
		r, policy := s.prior, s.pins.UnrelatedSHA256
		check := outcomeInspection(r, Expired, policy)
		check.StateSHA256 = r.plan.BeforeSHA256
		for _, change := range []func(*Receipt){
			func(r *Receipt) { r.observed.Event = Applied },
			func(r *Receipt) { r.observed.At-- },
			func(r *Receipt) { r.observed.PlanSHA256 = policy },
			func(r *Receipt) { r.observed.OwnershipSHA256 = policy },
			func(r *Receipt) { r.observed.StateSHA256 = r.plan.BeforeSHA256 },
			func(r *Receipt) { r.observed.AccessPreserved = false },
		} {
			bad := r
			change(&bad)
			if got, raw, err := bad.PrepareExpiry(policy, check); err != ErrTransition || got != (Observation{}) || raw != nil {
				t.Fatal("a later original state concealed an invalid verification", err)
			}
		}
		unverified := unverifiedExpiryFixture(t, kind, true, true)
		got, err := unverified.disputedExpiry(unverified.measure)
		requireNoRollbackReview(t, got, err)
		// The separate pre-verification path must also retain the original
		// application measurement when one was recorded.
		applied := unverified.prior
		applied.observed.OwnershipSHA256 = policy
		early := outcomeInspection(applied, Expired, policy)
		if got, raw, err := applied.PrepareUnverifiedExpiry(policy, early); err != ErrTransition || got != (Observation{}) || raw != nil {
			t.Fatal("missing ownership accepted before verification", err)
		}
		for _, change := range []func(*EffectInspection){
			func(i *EffectInspection) {
				if kind == Block {
					i.Plan.Address = "192.0.2.199"
				} else {
					i.Plan.Scope.TargetRef = "substitute"
				}
				digest, err := i.Plan.TargetDigest()
				if err != nil || digest == i.Plan.Scope.TargetSHA256 {
					t.Fatal("invalid substitute fixture", err)
				}
				i.Plan.Scope.TargetSHA256 = digest
			},
			func(i *EffectInspection) { i.Plan.OwnershipSHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.SSHSHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.ConsoleRecoverySHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.HASHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.ExclusionsSHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.LocalExpirySHA256 = policy },
			func(i *EffectInspection) { i.AccessPreserved = false },
			func(i *EffectInspection) { i.CurrentUnrelatedSHA256 = r.plan.AfterSHA256 },
			func(i *EffectInspection) { i.ObservedAt-- },
			func(i *EffectInspection) { i.StateSHA256 = r.plan.BeforeSHA256 },
			func(i *EffectInspection) { i.InspectionSHA256[1] = policy },
			func(i *EffectInspection) { i.CapsuleSHA256 = s.reviewer.CapsuleSHA256 },
			func(i *EffectInspection) { interruptCustody(t, s.source) },
		} {
			calls := 0
			got, err := s.disputedExpiry(func() (EffectInspection, time.Time, error) {
				i, now, err := s.measure()
				calls++
				if calls == 2 {
					change(&i)
				}
				return i, now, err
			})
			if calls != 2 {
				t.Fatal("missed final network inspection")
			}
			requireNoRollbackReview(t, got, err)
		}
	}
}
