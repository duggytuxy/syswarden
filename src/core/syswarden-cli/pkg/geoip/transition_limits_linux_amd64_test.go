package geoip

import (
	"net/netip"
	"strings"
	"testing"
)

func TestMaxMindTransitionBudgetsKeepBothDirectionsSeparate(t *testing.T) {
	const allIPv6 = "340282366920938463463374607431768211456"
	moves := CountryTransitions{"4294967296", allIPv6, "0", "18446744073709551616"}
	exact := CountryTransitionLimits(moves)
	if !exact.permits(moves) || exact.permits(moves.reverse()) {
		t.Fatal("direction or maximum lost")
	}
	for _, edit := range []func(*CountryTransitionLimits){
		func(l *CountryTransitionLimits) { l.AllowToBlockIPv4 = "4294967295" },
		func(l *CountryTransitionLimits) { l.AllowToBlockIPv4 = "4294967297" },
		func(l *CountryTransitionLimits) { l.AllowToBlockIPv6 = "340282366920938463463374607431768211455" },
		func(l *CountryTransitionLimits) { l.AllowToBlockIPv6 = "340282366920938463463374607431768211457" },
		func(l *CountryTransitionLimits) { l.BlockToAllowIPv6 = "18446744073709551615" },
	} {
		c := exact
		edit(&c)
		if c.permits(moves) {
			t.Fatal("invalid or exceeded limit")
		}
	}
	for _, raw := range []string{"", "00", "-0", "-1", "+1", "1.0", "1e4", " 1", strings.Repeat("9", 100)} {
		c := exact
		c.BlockToAllowIPv4 = raw
		if c.permits(moves) {
			t.Fatal("invalid decimal accepted")
		}
	}
}

func TestMaxMindRetainedLimitsFollowTheSelectedDirection(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		for _, mode := range []string{"refresh", "replace_expired", "rollback"} {
			t.Run(edition+"/"+mode, func(t *testing.T) {
				previous, target := syntheticMaxMindRefresh(t, edition)
				at := target.ReviewedAt + 1
				moves := CountryTransitions{"65536", "0", "0", "0"}
				switch mode {
				case "rollback":
					previous, target = target, previous
					moves = moves.reverse()
				case "replace_expired":
					at = previous.Generation.BuildEpoch + previous.Policy.MaxAgeSeconds
				}
				old := MaxMindRetentionLimit{previous.Policy.GenerationSHA256, at + 5}
				next := MaxMindRetentionLimit{target.Policy.GenerationSHA256, at + 8}
				required := []netip.Prefix{target.Generation.Networks[0].Network, target.Generation.Networks[6].Network}
				access, err := CheckMaxMindProtectedAccess(target, next, required, at)
				if err != nil {
					t.Fatal(err)
				}
				root, dir := syntheticCountryDirectory(t)
				if err := root.WriteFile(edition+".mmdb", []byte(syntheticCountryFile(edition, target.Generation.BuildEpoch)), 0600); err != nil {
					t.Fatal(err)
				}
				clock := func() int64 { return at }
				exact := CountryTransitionLimits(moves)
				for _, limit := range []CountryTransitionLimits{exact, CountryTransitionLimits(moves.reverse()), {}, {"0", "0", "0", "0"}} {
					if mode == "refresh" {
						plan := MaxMindRefreshPlan{PreviousPolicy: previous.Preview.PolicySHA256, NextPolicy: target.Preview.PolicySHA256, RequiredSHA256: access.RequiredSHA256, PreviousReviewedAt: previous.ReviewedAt, TargetReviewedAt: target.ReviewedAt, PreviousDeleteBy: old.DeleteBy, TargetDeleteBy: next.DeleteBy}
						local, got, err := plan.CheckLocalWithLimits(dir, previous, target, old, next, required, limit, clock)
						if limit == exact {
							if err != nil || local == (MaxMindLocalAccess{}) || got.Transitions != moves {
								t.Fatal(got, err)
							}
						} else if err != errTransitionLimit || local != (MaxMindLocalAccess{}) || got != (MaxMindRetainedRefresh{}) {
							t.Fatal("unapproved refresh", err)
						}
						continue
					}
					plan := recoveryPlan(mode, previous, target, at)
					plan.ValidUntil = at + 3
					plan.PreviousDeleteBy, plan.TargetDeleteBy = old.DeleteBy, next.DeleteBy
					local, got, err := plan.CheckLocalWithLimits(dir, previous, target, old, next, required, access.RequiredSHA256, limit, clock)
					if limit == exact {
						if err != nil || local == (MaxMindLocalAccess{}) || got.Transitions != moves {
							t.Fatal(got, err)
						}
					} else if err != errTransitionLimit || local != (MaxMindLocalAccess{}) || got != (MaxMindRecovery{}) {
						t.Fatal("unapproved recovery", err)
					}
				}
			})
		}
	}
}
