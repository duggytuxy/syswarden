package feedreview

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func pinExclusions(t *testing.T, c *reviewCase, local ...netip.Prefix) {
	t.Helper()
	pin, err := ProtectedNetworksSHA256(local)
	if err != nil {
		t.Fatal(err)
	}
	c.grant.Selection.ProtectedSHA256, c.grant.Protected = pin, local
}

func TestFeedConsumerProtectedNetworks(t *testing.T) {
	c := newReview(t)
	unchecked, err := c.read()
	if err != nil || unchecked.ProtectedOverlap != "not_checked" {
		t.Fatal("original review claimed to check local exclusions", err)
	}
	parse := netip.MustParsePrefix
	local := []netip.Prefix{parse("0.0.0.0/32"), parse("192.0.2.0/24"), parse("::1/128"), parse("2001:db8::/32"), parse("fc00::/7")}
	before := slices.Clone(local)
	c.grant.Protected = local
	reject(t, c) // Unpinned local inputs.
	pinExclusions(t, c, local...)
	reject(t, c) // The original approval did not include these exclusions.
	c.approve(t)
	check := func(v View, err error) {
		t.Helper()
		if err != nil || v.ProtectedOverlap != "disjoint" || v.PreviewSHA256 == unchecked.PreviewSHA256 ||
			v.Verified != "signature_and_bytes" || v.Applied != "unknown" || v.Enforced != "unknown" || v.Fetched != "unknown" {
			t.Fatal("incorrect local exclusion review", err)
		}
		wire, err := json.Marshal(v)
		if err != nil || strings.Contains(string(wire), c.grant.Selection.ProtectedSHA256) {
			t.Fatal("view disclosed private selection")
		}
		for _, prefix := range local {
			if strings.Contains(string(wire), prefix.Addr().String()) {
				t.Fatal("view disclosed an exclusion")
			}
		}
	}
	check(c.read())
	history := missedPublications(t, c, 2)
	check(c.catchUp(history))
	if !slices.Equal(local, before) {
		t.Fatal("read changed local exclusions")
	}
	c.grant.Protected = nil
	if got, err := c.catchUp(history); got != (View{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatal("missing local exclusions allowed an unchecked review")
	}
}

func TestFeedConsumerProtectedIntersections(t *testing.T) {
	c := newReview(t)
	// Reuse the two signed fixture parts. Test an exact address, a
	// narrower exception inside a feed prefix and a wider local range.
	v4 := strings.Fields(string(c.packet.Parts[0]))
	v6 := strings.Fields(string(c.packet.Parts[1]))
	host4, host6 := netip.MustParseAddr(v4[0]), netip.MustParseAddr(v6[1])
	net4, net6 := netip.MustParsePrefix(v4[1]), netip.MustParsePrefix(v6[0])
	for name, conflict := range map[string]netip.Prefix{
		"exact IPv4":  netip.PrefixFrom(host4, 32),
		"exact IPv6":  netip.PrefixFrom(host6, 128),
		"inside IPv4": netip.PrefixFrom(net4.Addr().Next(), 32),
		"inside IPv6": netip.PrefixFrom(net6.Addr().Next(), 128),
		"wider IPv4":  netip.PrefixFrom(host4, 16).Masked(),
		"wider IPv6":  netip.PrefixFrom(host6, 48).Masked(),
	} {
		t.Run(name, func(t *testing.T) {
			c := newReview(t)
			pinExclusions(t, c, netip.MustParsePrefix("0.0.0.0/32"), conflict)
			c.approve(t)
			before := c.grant.Selection
			reject(t, c)
			history := missedPublications(t, c, 2)
			if v, err := c.catchUp(history); v != (View{}) || !errors.Is(err, ErrUnavailable) || before != c.grant.Selection {
				t.Fatal("signed overlap exposed a partial result or changed the checkpoint")
			}
		})
	}
}

func TestFeedExclusionsRechecked(t *testing.T) {
	for _, step := range []string{"missing", "substitution", "replacement", "disabled"} {
		t.Run(step, func(t *testing.T) {
			c := newReview(t)
			pinExclusions(t, c, netip.MustParsePrefix("192.0.2.0/24"))
			c.approve(t)
			calls := 0
			current := func() (Grant, error) {
				calls++
				if calls == 2 {
					next := netip.MustParsePrefix("2001:db8::/32")
					switch step {
					case "missing":
						c.grant.Protected = nil
					case "substitution":
						c.grant.Protected[0] = next
					case "replacement":
						pinExclusions(t, c, next)
						c.approve(t)
					case "disabled":
						c.grant.Selection.ProtectedSHA256, c.grant.Protected = "", nil
						c.approve(t)
					}
				}
				return c.grant, nil
			}
			v, err := Read(c.reader, c.rows[0], c.rows[1], current, c.packet)
			if v != (View{}) || !errors.Is(err, ErrUnavailable) || calls != 2 {
				t.Fatal("changed exclusion scope survived the authority recheck")
			}
		})
	}
}

func TestFeedProtectedNetworkBounds(t *testing.T) {
	a := netip.MustParsePrefix("192.0.2.0/24")
	b := netip.MustParsePrefix("2001:db8::/32")
	for _, bad := range [][]netip.Prefix{
		nil, {}, {{}}, {b, a}, {a, a},
		{a, netip.MustParsePrefix("192.0.2.128/25")},
		{netip.MustParsePrefix("192.0.2.1/24")},
		{netip.MustParsePrefix("::ffff:192.0.2.1/128")},
	} {
		if digest, err := ProtectedNetworksSHA256(bad); digest != "" || !errors.Is(err, ErrUnavailable) {
			t.Fatal("invalid protected ranges produced a pin")
		}
	}
	entries := make([]netip.Prefix, MaxProtectedNetworks+1)
	addr := b.Addr()
	for i := range entries {
		entries[i] = netip.PrefixFrom(addr, 128)
		addr = addr.Next()
	}
	if _, err := ProtectedNetworksSHA256(entries[:MaxProtectedNetworks]); err != nil {
		t.Fatal(err)
	}
	if _, err := ProtectedNetworksSHA256(entries); !errors.Is(err, ErrUnavailable) {
		t.Fatal("over-budget selection accepted")
	}
}

func TestFeedLocalExclusionsDuringPeerReview(t *testing.T) {
	for _, step := range []int{1, 2} {
		c := newReview(t)
		pinExclusions(t, c, netip.MustParsePrefix("192.0.2.0/24"))
		c.approve(t)
		calls := 0
		changed := false
		current := func() (Grant, error) {
			calls++
			if calls == step {
				c.duringPeerRead = func() {
					changed = true
					c.grant.Protected[0] = netip.MustParsePrefix("198.51.100.0/24")
				}
			}
			return c.grant, nil
		}
		got, err := Read(c.reader, c.rows[0], c.rows[1], current, c.packet)
		if !changed || err != ErrUnavailable || got != (View{}) || calls != step {
			t.Error("local exclusion changed during peer review", step, calls, changed, err)
		}
	}
}
