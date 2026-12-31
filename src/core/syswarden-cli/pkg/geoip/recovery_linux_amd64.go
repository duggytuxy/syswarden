package geoip

import (
	"crypto/sha256"
	"errors"
)

// MaxMindRecoveryPlan must come from an independent review of the exact
// current and target policies. ValidUntil is exclusive and must respect
// both retention deadlines. All times are UTC Unix seconds.
type MaxMindRecoveryPlan struct {
	Mode                                 string
	PreviousPolicy, NextPolicy           [sha256.Size]byte
	PreviousReviewedAt, TargetReviewedAt int64
	PreviousDeleteBy, TargetDeleteBy     int64
	ValidFrom, ValidUntil                int64
}

// MaxMindRecovery contains only differences and timing. It grants no
// permission to install policy or retain a database.
type MaxMindRecovery struct {
	Mode                                       string
	Changes                                    MaxMindRefresh
	AllowIPv4, AllowIPv6, BlockIPv4, BlockIPv6 AddressChanges
	Transitions                                CountryTransitions `json:"-"`
	PreviousAgeSeconds                         int64
	TargetRemainingSeconds                     int64
	ValidUntil                                 int64
}

// MaxMindRetentionLimit comes from the independent retention review for
// one generation. DeleteBy is the earliest applicable exclusive deadline
// for the database, derived records and recovery copies, in UTC Unix seconds.
type MaxMindRetentionLimit struct {
	GenerationSHA256 [sha256.Size]byte
	DeleteBy         int64
}

func (l MaxMindRetentionLimit) permits(p MaxMindCountryPolicy, now int64) bool {
	return now > 0 && now < l.DeleteBy && l.GenerationSHA256 != [sha256.Size]byte{} &&
		l.GenerationSHA256 == p.GenerationSHA256
}

// MaxMindRetainedRefresh distinguishes prefix churn from exact address
// membership changes. Both clocks are relative to the supplied review time.
type MaxMindRetainedRefresh struct {
	Prefixes                                   MaxMindRefresh
	AllowIPv4, AllowIPv6, BlockIPv4, BlockIPv6 AddressChanges
	Transitions                                CountryTransitions `json:"-"`
	ComparisonRemainingSeconds                 int64
	TargetRemainingSeconds                     int64
}

// CompareRetainedMaxMindRefresh checks independent deletion limits before
// examining either retained projection. Both inputs must stay immutable
// throughout the review. The result cannot install or renew either policy.
func CompareRetainedMaxMindRefresh(previous, target MaxMindReview,
	previousLimit, targetLimit MaxMindRetentionLimit, now int64) (MaxMindRetainedRefresh, error) {
	if !previousLimit.permits(previous.Policy, now) || !targetLimit.permits(target.Policy, now) {
		return MaxMindRetainedRefresh{}, errors.New("invalid MaxMind refresh retention limits")
	}
	prefixes, err := CompareMaxMindRefresh(previous, target, now)
	if err != nil {
		return MaxMindRetainedRefresh{}, err
	}
	remaining := func(review MaxMindReview, limit MaxMindRetentionLimit) int64 {
		return min(review.Policy.MaxAgeSeconds-(now-review.Generation.BuildEpoch), limit.DeleteBy-now)
	}
	targetLeft := remaining(target, targetLimit)
	a, b := previous.Preview, target.Preview
	return MaxMindRetainedRefresh{
		Transitions:                measureMoves(a.Allow.IPv4, a.Allow.IPv6, a.Block.IPv4, a.Block.IPv6, b),
		Prefixes:                   prefixes,
		AllowIPv4:                  addressChanges(a.Allow.IPv4, b.Allow.IPv4),
		AllowIPv6:                  addressChanges(a.Allow.IPv6, b.Allow.IPv6),
		BlockIPv4:                  addressChanges(a.Block.IPv4, b.Block.IPv4),
		BlockIPv6:                  addressChanges(a.Block.IPv6, b.Block.IPv6),
		ComparisonRemainingSeconds: min(remaining(previous, previousLimit), targetLeft),
		TargetRemainingSeconds:     targetLeft,
	}, nil
}

// CompareRetainedMaxMindRecovery checks both limits before examining any
// records. A plan must fit in the permitted interval as originally approved.
// The remaining target lifetime cannot extend past its deletion deadline.
func CompareRetainedMaxMindRecovery(previous, target MaxMindReview, plan MaxMindRecoveryPlan,
	previousLimit, targetLimit MaxMindRetentionLimit, now int64) (MaxMindRecovery, error) {
	deadline := min(previousLimit.DeleteBy, targetLimit.DeleteBy)
	if plan.PreviousDeleteBy != previousLimit.DeleteBy || plan.TargetDeleteBy != targetLimit.DeleteBy ||
		!previousLimit.permits(previous.Policy, now) || !targetLimit.permits(target.Policy, now) || plan.ValidUntil > deadline {
		return MaxMindRecovery{}, errors.New("invalid MaxMind recovery retention limits")
	}
	result, err := CompareMaxMindRecovery(previous, target, plan, now)
	if err != nil {
		return MaxMindRecovery{}, err
	}
	result.TargetRemainingSeconds = min(result.TargetRemainingSeconds, targetLimit.DeleteBy-now)
	return result, nil
}

// CompareMaxMindRecovery permits historical comparison of an expired
// baseline or explicit rollback to a still-fresh previously reviewed build.
// Neither path allows changes to edition, selections or freshness policy.
// This comparison alone does not check independently supplied retention limits.
func CompareMaxMindRecovery(previous, target MaxMindReview, plan MaxMindRecoveryPlan, now int64) (MaxMindRecovery, error) {
	oldBuild, nextBuild := previous.Generation.BuildEpoch, target.Generation.BuildEpoch
	ageLimit := previous.Policy.MaxAgeSeconds
	if oldBuild <= 0 || nextBuild <= 0 || ageLimit <= 0 || ageLimit > maxMindReviewAgeSeconds ||
		plan.PreviousPolicy != previous.Preview.PolicySHA256 || plan.NextPolicy != target.Preview.PolicySHA256 ||
		plan.PreviousReviewedAt != previous.ReviewedAt || plan.TargetReviewedAt != target.ReviewedAt ||
		plan.ValidFrom < previous.ReviewedAt || plan.ValidFrom < target.ReviewedAt ||
		plan.ValidFrom > now || now >= plan.ValidUntil || plan.ValidUntil <= 0 ||
		plan.ValidUntil-oldBuild > maxMindReviewAgeSeconds || plan.ValidUntil-nextBuild > ageLimit {
		return MaxMindRecovery{}, errors.New("invalid MaxMind country recovery plan")
	}

	previousAt := now
	switch plan.Mode {
	case "replace_expired":
		if nextBuild <= oldBuild || target.ReviewedAt < previous.ReviewedAt ||
			plan.ValidFrom < oldBuild || plan.ValidFrom-oldBuild < ageLimit {
			return MaxMindRecovery{}, errors.New("invalid expired MaxMind country baseline")
		}
		// Recheck the historical input at the time it was still valid.
		// The target must independently pass revalidation at the current time.
		previousAt = previous.ReviewedAt
	case "rollback":
		if nextBuild >= oldBuild || target.ReviewedAt > previous.ReviewedAt {
			return MaxMindRecovery{}, errors.New("invalid MaxMind country rollback target")
		}
	default:
		return MaxMindRecovery{}, errors.New("unsupported MaxMind country recovery mode")
	}
	changes, err := compareMaxMindPolicies(previous, target, previousAt, now)
	if err != nil {
		return MaxMindRecovery{}, err
	}
	// Both projections were revalidated above. Compare from current to
	// target even for rollback, where the target is the older build.
	a, b := previous.Preview, target.Preview
	return MaxMindRecovery{
		Transitions: measureMoves(a.Allow.IPv4, a.Allow.IPv6, a.Block.IPv4, a.Block.IPv6, b),
		Mode:        plan.Mode, Changes: changes, PreviousAgeSeconds: now - oldBuild,
		AllowIPv4:              addressChanges(a.Allow.IPv4, b.Allow.IPv4),
		AllowIPv6:              addressChanges(a.Allow.IPv6, b.Allow.IPv6),
		BlockIPv4:              addressChanges(a.Block.IPv4, b.Block.IPv4),
		BlockIPv6:              addressChanges(a.Block.IPv6, b.Block.IPv6),
		TargetRemainingSeconds: ageLimit - (now - nextBuild), ValidUntil: plan.ValidUntil,
	}, nil
}
