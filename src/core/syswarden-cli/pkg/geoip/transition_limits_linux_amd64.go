package geoip

import (
	"errors"
	"math/big"
	"net/netip"
	"os"
)

// CountryTransitionLimits requires all four independently approved decimal
// ceilings. An explicit zero permits no direct moves in that direction.
// Provider switches and returns require separate sets of limits.
type CountryTransitionLimits CountryTransitions

var errTransitionLimit = errors.New("country transition outside reviewed limits")

func (limits CountryTransitionLimits) permits(actual CountryTransitions) bool {
	within := func(count, limit string, bits uint) bool {
		number := func(raw string) (*big.Int, bool) {
			if len(raw) == 0 || len(raw) > 39 {
				return nil, false
			}
			n, ok := new(big.Int).SetString(raw, 10)
			return n, ok && n.Sign() >= 0 && n.String() == raw && n.Cmp(new(big.Int).Lsh(big.NewInt(1), bits)) <= 0
		}
		n, ok := number(count)
		cap, valid := number(limit)
		return ok && valid && n.Cmp(cap) <= 0
	}
	return within(actual.AllowToBlockIPv4, limits.AllowToBlockIPv4, 32) &&
		within(actual.AllowToBlockIPv6, limits.AllowToBlockIPv6, 128) &&
		within(actual.BlockToAllowIPv4, limits.BlockToAllowIPv4, 32) &&
		within(actual.BlockToAllowIPv6, limits.BlockToAllowIPv6, 128)
}

// CheckLocalWithLimits releases a switch comparison only after source,
// lifetime and protected ingress verification and a separate movement check.
func (plan MaxMindSwitchPlan) CheckLocalWithLimits(dir *os.File, review MaxMindReview, limit MaxMindRetentionLimit, required []netip.Prefix, ceilings CountryTransitionLimits, clock func() int64) (MaxMindLocalAccess, MaxMindSwitch, error) {
	access, change, err := plan.CheckLocal(dir, review, limit, required, clock)
	if err != nil {
		return MaxMindLocalAccess{}, MaxMindSwitch{}, err
	}
	if !ceilings.permits(change.Transitions) {
		return MaxMindLocalAccess{}, MaxMindSwitch{}, errTransitionLimit
	}
	return access, change, nil
}

// CheckLocalWithLimits measures the return from the local generation to
// the embedded snapshot. Never apply the forward budget in reverse.
func (plan MaxMindReturnPlan) CheckLocalWithLimits(dir *os.File, review MaxMindReview, limit MaxMindRetentionLimit, required []netip.Prefix, ceilings CountryTransitionLimits, clock func() int64) (MaxMindReturn, error) {
	change, err := plan.CheckLocal(dir, review, limit, required, clock)
	if err != nil {
		return MaxMindReturn{}, err
	}
	if !ceilings.permits(change.Transitions) {
		return MaxMindReturn{}, errTransitionLimit
	}
	return change, nil
}
