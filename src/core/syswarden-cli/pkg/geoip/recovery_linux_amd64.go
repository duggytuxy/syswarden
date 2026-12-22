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
	ValidFrom, ValidUntil                int64
}

// MaxMindRecovery contains only differences and timing. It grants no
// permission to install policy or retain a database.
type MaxMindRecovery struct {
	Mode                   string
	Changes                MaxMindRefresh
	PreviousAgeSeconds     int64
	TargetRemainingSeconds int64
	ValidUntil             int64
}

// MaxMindRetentionLimit comes from the independent retention review for
// one generation. DeleteBy is the earliest applicable exclusive deadline
// for the database, derived records and recovery copies, in UTC Unix seconds.
type MaxMindRetentionLimit struct {
	GenerationSHA256 [sha256.Size]byte
	DeleteBy         int64
}

// CompareRetainedMaxMindRecovery checks both limits before examining any
// records. A plan must fit in the permitted interval as originally approved.
// The remaining target lifetime cannot extend past its deletion deadline.
func CompareRetainedMaxMindRecovery(previous, target MaxMindReview, plan MaxMindRecoveryPlan,
	previousLimit, targetLimit MaxMindRetentionLimit, now int64) (MaxMindRecovery, error) {
	deadline := min(previousLimit.DeleteBy, targetLimit.DeleteBy)
	if previousLimit.GenerationSHA256 == [sha256.Size]byte{} || targetLimit.GenerationSHA256 == [sha256.Size]byte{} ||
		previousLimit.GenerationSHA256 != previous.Policy.GenerationSHA256 ||
		targetLimit.GenerationSHA256 != target.Policy.GenerationSHA256 ||
		now <= 0 || now >= deadline || plan.ValidUntil > deadline {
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
	return MaxMindRecovery{
		Mode: plan.Mode, Changes: changes, PreviousAgeSeconds: now - oldBuild,
		TargetRemainingSeconds: ageLimit - (now - nextBuild), ValidUntil: plan.ValidUntil,
	}, nil
}
