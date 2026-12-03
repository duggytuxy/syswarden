//go:build linux

package system

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

type appliedPreparationTestOwner struct {
	events                    *[]string
	digest                    string
	checks, failCheck, closes int
	closeErr                  error
}

func (o *appliedPreparationTestOwner) SHA256() string { return o.digest }
func (o *appliedPreparationTestOwner) Revalidate(ctx context.Context) error {
	*o.events = append(*o.events, "check")
	o.checks++
	if o.checks == o.failCheck {
		return errors.New("original evidence drift")
	}
	return ctx.Err()
}
func (o *appliedPreparationTestOwner) Close() error {
	*o.events = append(*o.events, "close")
	o.closes++
	return o.closeErr
}

func TestActiveAPKPreparationRetainsAppliedAuthorityThroughReview(t *testing.T) {
	events := []string{}
	owner := &appliedPreparationTestOwner{events: &events, digest: strings.Repeat("a", 64)}
	want := &APKTransitionApprovalRequiredError{PlanSHA256: strings.Repeat("b", 64), Directory: "/private/preparation"}
	got := prepareAPKTransitionWithAppliedCustody(t.Context(), authenticatedAPKCandidate{}, func(context.Context) (nativeAppliedApprovalCustody, error) {
		events = append(events, "hold")
		return owner, nil
	}, func(context.Context, authenticatedAPKCandidate) error {
		events = append(events, "prepare")
		return want
	})
	if got != want || !reflect.DeepEqual(events, []string{"hold", "check", "prepare", "check", "close"}) || owner.closes != 1 {
		t.Fatal("original custody ordering differs", got, events)
	}
}

func TestActiveAPKPreparationWithholdsReviewOnEveryCustodyFailure(t *testing.T) {
	for _, kind := range []string{"missing-owner", "typed-nil", "partial-owner", "bad-digest", "initial-drift", "late-drift", "digest-drift", "close-failure", "cancelled", "nil-success", "preparation-failure"} {
		t.Run(kind, func(t *testing.T) {
			events := []string{}
			owner := &appliedPreparationTestOwner{events: &events, digest: strings.Repeat("a", 64)}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if kind == "initial-drift" {
				owner.failCheck = 1
			}
			if kind == "late-drift" {
				owner.failCheck = 2
			}
			if kind == "bad-digest" {
				owner.digest = "invalid"
			}
			if kind == "close-failure" {
				owner.closeErr = errors.New("closure failed")
			}
			calls := 0
			hold := func(context.Context) (nativeAppliedApprovalCustody, error) {
				if kind == "missing-owner" {
					return nil, nil
				}
				if kind == "typed-nil" {
					var p *appliedPreparationTestOwner
					return p, nil
				}
				if kind == "partial-owner" {
					return owner, errors.New("partial construction")
				}
				return owner, nil
			}
			prepare := func(context.Context, authenticatedAPKCandidate) error {
				calls++
				if kind == "digest-drift" {
					owner.digest = strings.Repeat("c", 64)
				}
				if kind == "cancelled" {
					cancel()
				}
				if kind == "nil-success" {
					return nil
				}
				if kind == "preparation-failure" {
					return errors.New("copy refused")
				}
				return &APKTransitionApprovalRequiredError{PlanSHA256: strings.Repeat("b", 64), Directory: "/private/preparation"}
			}
			err := prepareAPKTransitionWithAppliedCustody(ctx, authenticatedAPKCandidate{}, hold, prepare)
			var review *APKTransitionApprovalRequiredError
			if err == nil || errors.As(err, &review) {
				t.Fatal("failed custody exposed an accepted review", err)
			}
			if kind == "missing-owner" || kind == "typed-nil" {
				if owner.closes != 0 {
					t.Fatal("absent owner closed")
				}
			} else if owner.closes != 1 {
				t.Fatal("owner not closed exactly once")
			}
			if (kind == "initial-drift" || kind == "partial-owner" || kind == "bad-digest" || kind == "missing-owner" || kind == "typed-nil") && calls != 0 {
				t.Fatal("preparation preceded original custody")
			}
		})
	}
}
