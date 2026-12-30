package barracuda

import (
	"net/netip"
	"testing"
	"time"

	"syswarden-core/utils"
)

func TestBarracudaTimedCoverageRequiresFreshReadAtExpiry(t *testing.T) {
	start := time.Date(2026, 1, 2, 13, 0, 0, 0, time.UTC)
	now := start.Add(10 * time.Second)
	policy := utils.FirewallTargetPolicy{IsWhitelisted: func(string) (bool, error) { return false, nil }}
	// Offline fixtures only. These values exercise the public unicast policy.
	for _, ip := range []netip.Addr{
		netip.AddrFrom4([4]byte{23, 42, 18, 77}),
		netip.AddrFrom16([16]byte{0x26, 0x04, 0x25, 0x78, 0x21, 0x17, 0x22, 0x01, 0, 0, 0, 0, 0, 0, 0, 19}),
	} {
		m := Match{client: ip, start: start, end: start.Add(time.Hour)}
		early := TimedEntry{Prefix: netip.PrefixFrom(ip, ip.BitLen()-4).Masked(), Until: now.Add(5 * time.Second)}
		late := TimedEntry{Interval: Interval{ip, ip.Next()}, Until: now.Add(45 * time.Second)}
		unrelated := TimedEntry{Prefix: netip.PrefixFrom(ip.Prev(), ip.BitLen()), Until: m.end}
		limit := start.Add(60 * time.Second)
		for _, timed := range [][]TimedEntry{{early, late, unrelated}, {unrelated, late, early, late}} {
			snapshot := Coverage{Complete: true, Timed: timed}
			got, err := m.Review(now, 60, policy, snapshot)
			if err != nil || !got.AlreadyCovered || !got.RecheckAt.Equal(late.Until) || got.Deadline != limit || got.RemainingSeconds != 50 {
				t.Fatal("incorrect overlap or renewed deadline", err)
			}
			if _, err := m.Review(early.Until, 60, policy, snapshot); err == nil {
				t.Fatal("reused expired observation")
			}
			snapshot.Intervals = []Interval{{ip.Prev(), ip}}
			if got, err := m.Review(now, 60, policy, snapshot); err != nil || !got.RecheckAt.Equal(limit) {
				t.Fatal("permanent coverage ignored")
			}
		}
		over := late
		over.Until = m.end
		if got, err := m.Review(now, 60, policy, Coverage{Complete: true, Timed: []TimedEntry{over}}); err != nil || !got.RecheckAt.Equal(limit) {
			t.Fatal("timed coverage outlived local cap")
		}
		free, err := m.Review(late.Until, 60, policy, Coverage{Complete: true, Timed: []TimedEntry{unrelated}})
		if err != nil || free.AlreadyCovered || !free.RecheckAt.IsZero() || free.RemainingSeconds != 5 {
			t.Fatal("new read did not preserve original window")
		}
		for _, bad := range []TimedEntry{{}, {Until: start}, {Prefix: early.Prefix, Interval: late.Interval, Until: late.Until}, {Until: late.Until}, {Prefix: early.Prefix, Until: now}, {Interval: Interval{ip, ip.Prev()}, Until: m.end}} {
			c := Coverage{Complete: true, Prefixes: []netip.Prefix{early.Prefix}, Timed: []TimedEntry{bad}}
			if _, err := m.Review(now, 60, policy, c); err == nil {
				t.Fatal("a good prefix masked an invalid timed observation")
			}
		}
	}
}
