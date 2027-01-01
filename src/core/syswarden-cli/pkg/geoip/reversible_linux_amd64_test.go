package geoip

import (
	"net/netip"
	"testing"
)

func TestMaxMindRoundTripChecksBothFilesAndSharedDeadline(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			old, next := syntheticMaxMindRefresh(t, edition)
			at := next.ReviewedAt + 1
			oldLimit := MaxMindRetentionLimit{old.Policy.GenerationSHA256, at + 12}
			nextLimit := MaxMindRetentionLimit{next.Policy.GenerationSHA256, at + 15}
			required := []netip.Prefix{next.Generation.Networks[0].Network, next.Generation.Networks[6].Network}
			access, err := CheckMaxMindProtectedAccess(next, nextLimit, required, at)
			if err != nil {
				t.Fatal(err)
			}
			back := recoveryPlan("rollback", next, old, at)
			back.PreviousDeleteBy, back.TargetDeleteBy, back.ValidUntil = nextLimit.DeleteBy, oldLimit.DeleteBy, at+10
			forward := MaxMindRefreshPlan{PreviousPolicy: old.Preview.PolicySHA256, NextPolicy: next.Preview.PolicySHA256,
				RequiredSHA256: access.RequiredSHA256, PreviousReviewedAt: old.ReviewedAt, TargetReviewedAt: next.ReviewedAt,
				PreviousDeleteBy: oldLimit.DeleteBy, TargetDeleteBy: nextLimit.DeleteBy}
			moves := CountryTransitions{"65536", "0", "0", "0"}
			plan := MaxMindRoundTripPlan{Forward: forward, Return: back, OutboundLimits: CountryTransitionLimits(moves),
				ReturnLimits: CountryTransitionLimits(moves.reverse()), MinimumSeconds: 8}
			a, adir := syntheticCountryDirectory(t)
			b, bdir := syntheticCountryDirectory(t)
			name := edition + ".mmdb"
			if err := a.WriteFile(name, []byte(syntheticCountryFile(edition, old.Generation.BuildEpoch)), 0600); err != nil {
				t.Fatal(err)
			}
			if err := b.WriteFile(name, []byte(syntheticCountryFile(edition, next.Generation.BuildEpoch)), 0600); err != nil {
				t.Fatal(err)
			}
			check := func(candidate MaxMindRoundTripPlan, clock func() int64, want MaxMindRoundTrip) {
				t.Helper()
				got, e := candidate.CheckLocal(adir, bdir, old, next, oldLimit, nextLimit, required, clock)
				if got != want || (e == nil) != (want != (MaxMindRoundTrip{})) {
					t.Fatal(got, e)
				}
			}
			for _, elapsed := range []int64{0, 2, 3, 10, -1} {
				calls := 0
				var want MaxMindRoundTrip
				if elapsed == 0 || elapsed == 2 {
					want = MaxMindRoundTrip{moves, moves.reverse(), at + elapsed, at + 10}
				}
				check(plan, func() int64 {
					calls++
					if calls >= 5 {
						return at + elapsed
					}
					return at
				}, want)
			}
			fixed := func() int64 { return at }
			for _, edit := range []func(*MaxMindRoundTripPlan){
				func(p *MaxMindRoundTripPlan) { p.ReturnLimits = p.OutboundLimits },
				func(p *MaxMindRoundTripPlan) { p.OutboundLimits = p.ReturnLimits },
				func(p *MaxMindRoundTripPlan) { p.Return.ValidUntil = at + 13 },
				func(p *MaxMindRoundTripPlan) { p.Return.Mode = "replace_expired" },
				func(p *MaxMindRoundTripPlan) { p.MinimumSeconds = 0 },
				func(p *MaxMindRoundTripPlan) { p.Forward.RequiredSHA256[0] ^= 1 },
			} {
				invalid := plan
				edit(&invalid)
				check(invalid, fixed, MaxMindRoundTrip{})
			}
			if r, e := plan.CheckLocal(adir, adir, old, next, oldLimit, nextLimit, required, fixed); e == nil || r != (MaxMindRoundTrip{}) {
				t.Fatal("one file cannot prove both paths")
			}
			calls := 0
			check(plan, func() int64 {
				calls++
				if calls == 5 {
					if err := b.Remove(name); err != nil {
						t.Fatal(err)
					}
					if err := b.WriteFile(name, []byte(syntheticCountryFile(edition, next.Generation.BuildEpoch)), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return at
			}, MaxMindRoundTrip{})
			if calls < 5 {
				t.Fatal("replacement case never reached the reverse read")
			}
			if err := a.Remove(name); err != nil {
				t.Fatal(err)
			}
			check(plan, fixed, MaxMindRoundTrip{})
		})
	}
}
