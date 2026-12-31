package geoip

import (
	"net/netip"
	"testing"
)

func TestMaxMindCountryRetainedRefresh(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			previous, next := syntheticMaxMindRefresh(t, edition)
			// Split an unchanged IPv6 allowance and retain the other
			// fixture changes, including the IPv4 move from allow to block.
			g := next.Generation
			g.Networks[0].Network = netip.MustParsePrefix("2400:2::/33")
			g.Networks = append(g.Networks, MaxMindCountryNetwork{Network: netip.MustParsePrefix("2400:2:8000::/33"), Country: "FR"})
			next = syntheticMaxMindReview(t, g, next.Policy)
			now := next.ReviewedAt + 1
			a := MaxMindRetentionLimit{previous.Policy.GenerationSHA256, now + 1}
			b := MaxMindRetentionLimit{next.Policy.GenerationSHA256, now + 3}
			want := MaxMindRetainedRefresh{
				Transitions: CountryTransitions{"65536", "0", "0", "0"},
				Prefixes: MaxMindRefresh{
					PreviousPolicy: previous.Preview.PolicySHA256, NextPolicy: next.Preview.PolicySHA256,
					AllowIPv4: PrefixChanges{Removed: 1}, AllowIPv6: PrefixChanges{Added: 2, Removed: 1},
					BlockIPv4: PrefixChanges{Added: 1}, BlockIPv6: PrefixChanges{Added: 1, Removed: 1},
				},
				AllowIPv4: AddressChanges{"0", "65536"}, AllowIPv6: AddressChanges{"0", "0"},
				BlockIPv4: AddressChanges{"65536", "0"}, BlockIPv6: AddressChanges{"79228162514264337593543950336", "79228162514264337593543950336"},
				ComparisonRemainingSeconds: 1, TargetRemainingSeconds: 3,
			}
			check := func(at int64) {
				t.Helper()
				if got, err := CompareRetainedMaxMindRefresh(previous, next, a, b, at); err != nil || got != want {
					t.Fatal("incorrect retained refresh", got, err)
				}
			}
			check(now)
			reject := func(old, target MaxMindRetentionLimit, at int64) {
				t.Helper()
				if got, err := CompareRetainedMaxMindRefresh(previous, next, old, target, at); err == nil || got != (MaxMindRetainedRefresh{}) {
					t.Fatal("unverified retained refresh exposed a result")
				}
			}
			reject(b, a, now)
			reject(a, b, 0)
			reject(a, b, a.DeleteBy)
			a.DeleteBy = next.Generation.BuildEpoch + next.Policy.MaxAgeSeconds + 1
			want.ComparisonRemainingSeconds = 3
			check(now)
			reject(a, b, b.DeleteBy)
			b.DeleteBy = a.DeleteBy
			expiry := previous.Generation.BuildEpoch + previous.Policy.MaxAgeSeconds
			want.ComparisonRemainingSeconds, want.TargetRemainingSeconds = 1, 61
			check(expiry - 1)
			reject(a, b, expiry)
			next.Preview.Allow.IPv6[0] = "invalid"
			reject(a, b, now)
		})
	}
}

func recoveryPlan(mode string, previous, target MaxMindReview, at int64) MaxMindRecoveryPlan {
	return MaxMindRecoveryPlan{
		Mode: mode, PreviousPolicy: previous.Preview.PolicySHA256, NextPolicy: target.Preview.PolicySHA256,
		PreviousReviewedAt: previous.ReviewedAt, TargetReviewedAt: target.ReviewedAt,
		ValidFrom: at, ValidUntil: target.Generation.BuildEpoch + target.Policy.MaxAgeSeconds,
	}
}

func TestMaxMindCountryRecoveryAddressImpact(t *testing.T) {
	for _, mode := range []string{"rollback", "replace_expired"} {
		t.Run(mode, func(t *testing.T) {
			previous, next := syntheticMaxMindRefresh(t, "GeoLite2-Country")
			g := next.Generation
			g.Networks[0].Network = netip.MustParsePrefix("2400:2::/33")
			g.Networks = append(g.Networks, MaxMindCountryNetwork{Network: netip.MustParsePrefix("2400:2:8000::/33"), Country: "FR"})
			next = syntheticMaxMindReview(t, g, next.Policy)
			at := previous.Generation.BuildEpoch + previous.Policy.MaxAgeSeconds
			allow, block := AddressChanges{"0", "65536"}, AddressChanges{"65536", "0"}
			if mode == "rollback" {
				previous, next = next, previous
				allow, block = block, allow
				at = previous.ReviewedAt + 1
			}
			plan := recoveryPlan(mode, previous, next, at)
			old := MaxMindRetentionLimit{previous.Policy.GenerationSHA256, plan.ValidUntil}
			target := MaxMindRetentionLimit{next.Policy.GenerationSHA256, plan.ValidUntil}
			plan.PreviousDeleteBy, plan.TargetDeleteBy = old.DeleteBy, target.DeleteBy
			got, err := CompareRetainedMaxMindRecovery(previous, next, plan, old, target, at)
			const size = "79228162514264337593543950336"
			if err != nil || got.AllowIPv4 != allow || got.BlockIPv4 != block ||
				got.AllowIPv6 != (AddressChanges{"0", "0"}) || got.BlockIPv6 != (AddressChanges{size, size}) ||
				got.Changes.AllowIPv6.Added+got.Changes.AllowIPv6.Removed != 3 {
				t.Fatal("incorrect recovery impact", got, err)
			}
			next.Preview.Block.IPv6[0] = "invalid"
			if got, err := CompareRetainedMaxMindRecovery(previous, next, plan, old, target, at); err == nil || got != (MaxMindRecovery{}) {
				t.Fatal("changed projection disclosed a recovery impact")
			}
		})
	}
}

func TestMaxMindCountryRecoveryRetentionLimits(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		for _, mode := range []string{"replace_expired", "rollback"} {
			t.Run(edition+"/"+mode, func(t *testing.T) {
				previous, target := syntheticMaxMindRefresh(t, edition)
				at := previous.Generation.BuildEpoch + previous.Policy.MaxAgeSeconds
				if mode == "rollback" {
					previous, target = target, previous
					at = previous.ReviewedAt + 1
				}
				plan := recoveryPlan(mode, previous, target, at)
				want, err := CompareMaxMindRecovery(previous, target, plan, at)
				if err != nil || want.TargetRemainingSeconds < 3 {
					t.Fatal("invalid baseline comparison", err)
				}
				a := MaxMindRetentionLimit{GenerationSHA256: previous.Policy.GenerationSHA256, DeleteBy: plan.ValidUntil}
				b := MaxMindRetentionLimit{GenerationSHA256: target.Policy.GenerationSHA256, DeleteBy: plan.ValidUntil + 1}
				plan.PreviousDeleteBy, plan.TargetDeleteBy = a.DeleteBy, b.DeleteBy
				if got, err := CompareRetainedMaxMindRecovery(previous, target, plan, a, b, at); err != nil || got != want {
					t.Fatal("valid retention evidence changed the comparison", err)
				}
				reject := func(p MaxMindRecoveryPlan, old, next MaxMindRetentionLimit, now int64) {
					t.Helper()
					if got, err := CompareRetainedMaxMindRecovery(previous, target, p, old, next, now); err == nil || got != (MaxMindRecovery{}) {
						t.Fatal("invalid retention or recovery evidence exposed a comparison")
					}
				}
				reject(plan, b, a, at)
				reject(plan, MaxMindRetentionLimit{}, b, at)
				reject(plan, a, MaxMindRetentionLimit{}, at)
				changed := plan
				changed.NextPolicy[0] ^= 1
				reject(changed, a, b, at)
				for _, limit := range []*MaxMindRetentionLimit{&a, &b} {
					original := *limit
					for _, deadline := range []int64{0, at - 1, at, at + 1} {
						limit.DeleteBy = deadline
						reject(plan, a, b, at)
					}
					*limit = original
				}
				// Only a separately shortened plan can respect these limits.
				a.DeleteBy, b.DeleteBy = at+1, at+2
				plan.PreviousDeleteBy, plan.TargetDeleteBy = a.DeleteBy, b.DeleteBy
				plan.ValidUntil, want.ValidUntil, want.TargetRemainingSeconds = at+1, at+1, 2
				if got, err := CompareRetainedMaxMindRecovery(previous, target, plan, a, b, at); err != nil || got != want {
					t.Fatal("comparison deadline and target lifetime were conflated", err)
				}
				reject(plan, a, b, at+1)
			})
		}
	}
}

func TestMaxMindCountryRecoveryBindsReviewTimes(t *testing.T) {
	for _, mode := range []string{"replace_expired", "rollback"} {
		for _, changed := range []string{"previous", "target"} {
			t.Run(mode+"/"+changed, func(t *testing.T) {
				previous, target := syntheticMaxMindRefresh(t, "GeoIP2-Country")
				at := previous.Generation.BuildEpoch + previous.Policy.MaxAgeSeconds
				if mode == "rollback" {
					previous, target = target, previous
					at = previous.ReviewedAt + 10
				}
				plan := recoveryPlan(mode, previous, target, at)
				if _, err := CompareMaxMindRecovery(previous, target, plan, at); err != nil {
					t.Fatal(err)
				}
				edited := &previous
				if changed == "target" {
					edited = &target
				}
				edited.ReviewedAt++
				edited.Preview.AgeSeconds++
				// Policy digests cover the selection but omit the review clock.
				if _, err := edited.Preview.Revalidate(edited.Generation, edited.Policy, edited.ReviewedAt, edited.ReviewedAt); err != nil {
					t.Fatal("edited example was already internally inconsistent", err)
				}
				if got, err := CompareMaxMindRecovery(previous, target, plan, at); err == nil || got != (MaxMindRecovery{}) {
					t.Fatal("independent plan accepted altered review chronology")
				}
			})
		}
	}
}

func TestMaxMindCountryRecovery(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			older, newer := syntheticMaxMindRefresh(t, edition)
			beforeExpiry := newer.ReviewedAt + 1
			forward, err := CompareMaxMindRefresh(older, newer, beforeExpiry)
			if err != nil {
				t.Fatal(err)
			}
			rollback := recoveryPlan("rollback", newer, older, beforeExpiry)
			at := rollback.ValidUntil - 1
			got, err := CompareMaxMindRecovery(newer, older, rollback, at)
			reverse := MaxMindRefresh{
				PreviousPolicy: forward.NextPolicy, NextPolicy: forward.PreviousPolicy,
				AllowIPv4: PrefixChanges{Added: 1}, BlockIPv4: PrefixChanges{Removed: 1}, BlockIPv6: PrefixChanges{Added: 1, Removed: 1},
			}
			if err != nil || got.Mode != "rollback" || got.Changes != reverse || got.ValidUntil != rollback.ValidUntil ||
				got.TargetRemainingSeconds != 1 || got.PreviousAgeSeconds != at-newer.Generation.BuildEpoch {
				t.Fatal("rollback lost the original deadline or direction", err)
			}
			at++
			if got, err := CompareMaxMindRecovery(newer, older, rollback, at); err == nil || got != (MaxMindRecovery{}) {
				t.Fatal("rollback renewed expired protection")
			}
			replace := recoveryPlan("replace_expired", older, newer, at)
			got, err = CompareMaxMindRecovery(older, newer, replace, at)
			if err != nil || got.Mode != "replace_expired" || got.Changes != forward || got.ValidUntil != replace.ValidUntil ||
				got.TargetRemainingSeconds != 60 || got.PreviousAgeSeconds != older.Policy.MaxAgeSeconds {
				t.Fatal("historical comparison did not preserve the deadline or prefix differences", err)
			}
			if _, err := CompareMaxMindRefresh(older, newer, at); err == nil {
				t.Fatal("historical comparison renewed the old baseline")
			}
		})
	}
}

func TestMaxMindCountryRejectsRecovery(t *testing.T) {
	for _, fault := range []string{"missing mode", "wrong direction", "unpinned baseline", "unpinned target",
		"clock rollback", "premature", "plan expired", "deadline extension", "baseline changed", "target changed",
		"baseline expired at review", "same source", "changed policy", "changed limit", "outside review window",
		"unreviewed rollback", "late rollback", "rollback to newer"} {
		t.Run(fault, func(t *testing.T) {
			old, next := syntheticMaxMindRefresh(t, "GeoIP2-Country")
			at := old.Generation.BuildEpoch + old.Policy.MaxAgeSeconds
			plan := recoveryPlan("replace_expired", old, next, at)
			switch fault {
			case "missing mode":
				plan.Mode = ""
			case "wrong direction":
				old, next = next, old
			case "unpinned baseline":
				plan.PreviousPolicy[0] ^= 1
			case "unpinned target":
				plan.NextPolicy[0] ^= 1
			case "clock rollback":
				at--
			case "premature":
				plan.ValidFrom--
			case "plan expired":
				plan.ValidUntil = at
			case "deadline extension":
				plan.ValidUntil++
			case "baseline changed":
				old.Preview.Block.IPv4 = nil
			case "target changed":
				next.Preview.Allow.IPv6 = nil
			case "baseline expired at review":
				old.ReviewedAt = at
				old.Preview.AgeSeconds = old.Policy.MaxAgeSeconds
				plan.PreviousReviewedAt = old.ReviewedAt
			case "same source", "changed policy", "changed limit", "outside review window":
				switch fault {
				case "same source":
					next.Generation.DatabaseSHA256 = old.Generation.DatabaseSHA256
				case "changed policy":
					next.Policy.AllowCountries, next.Policy.BlockCountries = "de", "fr"
				case "changed limit":
					next.Policy.MaxAgeSeconds--
				case "outside review window":
					next.Generation.BuildEpoch += maxMindReviewAgeSeconds
					at = next.Generation.BuildEpoch + 100
				}
				next = syntheticMaxMindReview(t, next.Generation, next.Policy)
				plan = recoveryPlan("replace_expired", old, next, at)
			case "unreviewed rollback", "late rollback":
				old, next = next, old
				at = old.ReviewedAt + 1
				plan = recoveryPlan("rollback", old, next, at)
				if fault == "unreviewed rollback" {
					plan.ValidFrom = old.ReviewedAt - 1
				} else {
					next.ReviewedAt = at
					next.Preview.AgeSeconds = at - next.Generation.BuildEpoch
					plan.TargetReviewedAt = next.ReviewedAt
				}
			case "rollback to newer":
				plan.Mode = "rollback"
				plan.ValidFrom, at = next.ReviewedAt, next.ReviewedAt
			}
			if got, err := CompareMaxMindRecovery(old, next, plan, at); err == nil || got != (MaxMindRecovery{}) {
				t.Fatal("invalid recovery disclosed partial counts or accepted a stale target")
			}
		})
	}
}
