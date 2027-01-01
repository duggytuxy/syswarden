package geoip

import (
	"net/netip"
	"os"
)

// MaxMindRoundTripPlan combines two independent authorizations. A forward
// comparison must never implicitly authorize reuse of the older database.
type MaxMindRoundTripPlan struct {
	Forward                      MaxMindRefreshPlan
	Return                       MaxMindRecoveryPlan
	OutboundLimits, ReturnLimits CountryTransitionLimits
	MinimumSeconds               int64
}

// MaxMindRoundTrip is a time-limited review, not an activation receipt.
// ValidUntil is exclusive and no later than either retention deadline.
type MaxMindRoundTrip struct {
	Forward, Return       CountryTransitions
	CheckedAt, ValidUntil int64
}

func heldCountryFile(dir *os.File, name string) (maxMindSourceIdentity, bool) {
	parent, err := dir.SyscallConn()
	if err != nil {
		return maxMindSourceIdentity{}, false
	}
	var id maxMindSourceIdentity
	var ok bool
	err = parent.Control(func(fd uintptr) { id, ok = maxMindSourceStat(int(fd), name) })
	return id, ok && err == nil
}

// CheckLocal verifies a staged replacement and its retained rollback copy
// under the same protected ingress requirement. Keep both review records,
// network lists and directory handles immutable throughout the operation.
func (plan MaxMindRoundTripPlan) CheckLocal(oldDir, nextDir *os.File, old, next MaxMindReview,
	oldLimit, nextLimit MaxMindRetentionLimit, required []netip.Prefix, clock func() int64) (MaxMindRoundTrip, error) {
	var empty MaxMindRoundTrip
	edition := old.Policy.Edition
	if oldDir == nil || nextDir == nil || clock == nil || plan.Return.Mode != "rollback" || plan.MinimumSeconds < 1 ||
		(edition != "GeoLite2-Country" && edition != "GeoIP2-Country") || next.Policy.Edition != edition {
		return empty, errMaxMindSource
	}
	start := clock()
	if !oldLimit.permits(old.Policy, start) || !nextLimit.permits(next.Policy, start) || plan.Return.ValidFrom > start ||
		plan.Return.ValidUntil <= start || plan.Return.ValidUntil-start < plan.MinimumSeconds {
		return empty, errMaxMindSource
	}
	name := edition + ".mmdb"
	first, ok := heldCountryFile(oldDir, name)
	if !ok {
		return empty, errMaxMindSource
	}
	second, ok := heldCountryFile(nextDir, name)
	if !ok || (first.file.Dev == second.file.Dev && first.file.Ino == second.file.Ino) {
		return empty, errMaxMindSource
	}

	// Keep one monotonic observation window across both independently timed
	// reads. Refuse an expired return approval even during the forward read.
	last := start
	now := func() int64 {
		at := clock()
		if at < last || at >= plan.Return.ValidUntil || at >= oldLimit.DeleteBy || at >= nextLimit.DeleteBy {
			return 0
		}
		last = at
		return at
	}
	_, forward, e := plan.Forward.CheckLocalWithLimits(nextDir, old, next, oldLimit, nextLimit, required, plan.OutboundLimits, now)
	if e != nil {
		return empty, e
	}
	left := forward.ComparisonRemainingSeconds
	checked := last
	_, back, e := plan.Return.CheckLocalWithLimits(oldDir, next, old, nextLimit, oldLimit, required, plan.Forward.RequiredSHA256, plan.ReturnLimits, now)
	if e != nil {
		return empty, e
	}
	if back.Transitions != forward.Transitions.reverse() {
		return empty, errMaxMindSource
	}
	end := now()
	if end == 0 || end-checked >= left {
		return empty, errMaxMindSource
	}
	until := min(checked+left, plan.Return.ValidUntil, oldLimit.DeleteBy, nextLimit.DeleteBy)
	if until <= end || until-end < plan.MinimumSeconds {
		return empty, errMaxMindSource
	}
	a, ok := heldCountryFile(oldDir, name)
	if !ok || a != first {
		return empty, errMaxMindSource
	}
	b, ok := heldCountryFile(nextDir, name)
	if !ok || b != second {
		return empty, errMaxMindSource
	}
	return MaxMindRoundTrip{Forward: forward.Transitions, Return: back.Transitions, CheckedAt: end, ValidUntil: until}, nil
}
