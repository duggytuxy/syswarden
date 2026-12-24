package geoip

import (
	"net/netip"
	"slices"
	"testing"
)

func TestMaxMindProtectedAccess(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			previous, next := syntheticMaxMindRefresh(t, edition)
			g := previous.Generation
			now := next.ReviewedAt
			rows := g.Networks
			host := func(i int) netip.Prefix {
				addr := rows[i].Network.Addr().Next()
				return netip.PrefixFrom(addr, addr.BitLen())
			}
			required := []netip.Prefix{rows[0].Network, host(4)}
			original := slices.Clone(required)
			check := func(r MaxMindReview, want bool, networks ...netip.Prefix) MaxMindAccessCheck {
				t.Helper()
				limit := MaxMindRetentionLimit{r.Policy.GenerationSHA256, now + 7}
				got, err := CheckMaxMindProtectedAccess(r, limit, networks, now)
				if want {
					if err != nil || got.PolicySHA256 != r.Preview.PolicySHA256 || got.RequiredSHA256 == [32]byte{} || got.RemainingSeconds != 7 {
						t.Fatal("incorrect access result", err)
					}
				} else if err == nil || got != (MaxMindAccessCheck{}) {
					t.Fatal("unsafe or incomplete access review released a result")
				}
				return got
			}
			before := check(previous, true, required...)
			if !slices.Equal(required, original) || check(previous, true, required[1], required[0]) != before {
				t.Fatal("access review changed or depended on caller order")
			}
			if check(previous, true, host(0)).RequiredSHA256 == before.RequiredSHA256 {
				t.Fatal("scope pin ignored the protected networks")
			}
			check(next, false, required...) // The IPv4 host moved to a blocked country.
			check(previous, false, host(2)) // Missing location, even with registration.
			check(previous, false, host(3))
			check(previous, false, host(5))

			// Two adjacent IPv6 entries cover the required range. One
			// missing half must refuse the entire dual-stack review.
			g.Networks = slices.Clone(rows)
			base := rows[0].Network.Addr()
			upper := base.As16()
			upper[4] |= 0x80
			g.Networks[0].Network = netip.PrefixFrom(base, 33)
			g.Networks = append(g.Networks, MaxMindCountryNetwork{Network: netip.PrefixFrom(netip.AddrFrom16(upper), 33), Country: "FR"})
			check(syntheticMaxMindReview(t, g, previous.Policy), true, required...)
			g.Networks[len(g.Networks)-1].Country = ""
			check(syntheticMaxMindReview(t, g, previous.Policy), false, required...)

			policy := previous.Policy
			policy.AllowCountries = ""
			blockOnly := syntheticMaxMindReview(t, previous.Generation, policy)
			check(blockOnly, true, host(2), host(5))
			check(blockOnly, false, host(1))
			check(blockOnly, false, netip.PrefixFrom(rows[1].Network.Addr(), 15).Masked())
		})
	}
}

func TestMaxMindProtectedAccessRequiresFreshInputs(t *testing.T) {
	g, policy := syntheticMaxMind(t, "GeoLite2-Country")
	r := syntheticMaxMindReview(t, g, policy)
	now := r.ReviewedAt
	limit := MaxMindRetentionLimit{policy.GenerationSHA256, now + policy.MaxAgeSeconds}
	p := g.Networks[0].Network
	required := []netip.Prefix{p}
	refuse := func(scope []netip.Prefix, l MaxMindRetentionLimit, at int64) {
		t.Helper()
		if got, err := CheckMaxMindProtectedAccess(r, l, scope, at); err == nil || got != (MaxMindAccessCheck{}) {
			t.Fatal("invalid review returned protected access")
		}
	}
	for _, scope := range [][]netip.Prefix{
		nil, {{}}, {p, p}, {p, netip.PrefixFrom(p.Addr(), 128)},
		{netip.PrefixFrom(p.Addr().Next(), p.Bits())}, {netip.MustParsePrefix("::ffff:192.0.2.1/128")},
		{netip.MustParsePrefix("192.0.2.0/24")}, make([]netip.Prefix, MaxMindAccessLimit+1),
	} {
		refuse(scope, limit, now)
	}
	refuse(required, MaxMindRetentionLimit{policy.GenerationSHA256, now}, now)
	refuse(required, MaxMindRetentionLimit{g.DatabaseSHA256, limit.DeleteBy}, now)
	refuse(required, limit, now-1)
	expiry := g.BuildEpoch + policy.MaxAgeSeconds
	if got, err := CheckMaxMindProtectedAccess(r, limit, required, expiry-1); err != nil || got.RemainingSeconds != 1 {
		t.Fatal("freshness did not limit the access review", err)
	}
	refuse(required, limit, expiry)
	r.Preview.Allow.IPv6[0] = ""
	refuse(required, limit, now)
}
