package feedreview

import (
	"bytes"
	"math/big"
	"net/netip"
	"strings"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/utils"
)

const maxFeedNetworks = 250000

// FeedEntryRange counts canonical entries, not individual addresses.
// Both endpoints are inclusive.
type FeedEntryRange struct{ Min, Max int }

// FeedEntryLimits is an optional local condition on the complete target.
// A configured policy must cover every selected family. The combined
// packet ceiling still applies even when both individual ranges pass.
type FeedEntryLimits struct{ IPv4, IPv6 FeedEntryRange }

// FeedAddressLimits bounds the number of addresses covered by the complete
// target per selected family. A single IPv6 /64 already exceeds uint64.
// Use canonical positive decimal strings and omit unselected families.
type FeedAddressLimits struct{ IPv4, IPv6 string }

// An explicit zero permits representation changes with identical coverage.
// Compare the symmetric difference against at most one family address space.
func validAddressChanges(raw, family string) bool {
	if raw == "" || raw == "0" {
		return true
	}
	if family == "ipv4" {
		return (FeedAddressLimits{IPv4: raw}).valid(true, false, FeedEntryLimits{})
	}
	return (FeedAddressLimits{IPv6: raw}).valid(false, true, FeedEntryLimits{})
}

func (l FeedAddressLimits) valid(ipv4, ipv6 bool, entries FeedEntryLimits) bool {
	if l == (FeedAddressLimits{}) {
		return true
	}
	valid := func(raw string, selected bool, bits uint, minimum int) bool {
		if !selected {
			return raw == ""
		}
		if len(raw) == 0 || len(raw) > 39 {
			return false
		}
		n, ok := new(big.Int).SetString(raw, 10)
		return ok && n.Sign() > 0 && n.String() == raw &&
			n.Cmp(new(big.Int).Lsh(big.NewInt(1), bits)) <= 0 &&
			n.Cmp(big.NewInt(int64(minimum))) >= 0
	}
	return valid(l.IPv4, ipv4, 32, entries.IPv4.Min) && valid(l.IPv6, ipv6, 128, entries.IPv6.Min)
}

func (l FeedEntryLimits) valid(ipv4, ipv6 bool) bool {
	if l == (FeedEntryLimits{}) {
		return true
	}
	valid := func(r FeedEntryRange, selected bool) bool {
		if !selected {
			return r == (FeedEntryRange{})
		}
		return r.Min > 0 && r.Min <= r.Max && r.Max <= maxFeedNetworks
	}
	return valid(l.IPv4, ipv4) && valid(l.IPv6, ipv6) && l.IPv4.Min+l.IPv6.Min <= maxFeedNetworks
}

func parseFeedNetwork(value string) (netip.Prefix, error) {
	if strings.Contains(value, "/") {
		return netip.ParsePrefix(value)
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// Require one LF-terminated, numerically ordered sequence per family. Check
// the total count before parsing any lines. Size, digest, family order and
// nonempty parts have already been checked by the signed packet reader.
func (s Selection) validFeedNetworks(parts []v5.FeedPart, data [][]byte, remaining int, protected []netip.Prefix) bool {
	if len(data) == 0 || len(parts) != len(data) {
		return false
	}
	l := s.EntryLimits
	for i, body := range data {
		count := bytes.Count(body, []byte{'\n'})
		remaining -= count
		bounds := l.IPv4
		if parts[i].Family == "ipv6" {
			bounds = l.IPv6
		}
		if len(body) == 0 || remaining < 0 || l != (FeedEntryLimits{}) && (count < bounds.Min || count > bounds.Max) {
			return false
		}
	}
	for i, body := range data {
		var previous netip.Prefix
		var budget, size, zero big.Int
		limit := s.AddressLimits.IPv4
		if parts[i].Family == "ipv6" {
			limit = s.AddressLimits.IPv6
		}
		if limit != "" {
			if _, ok := budget.SetString(limit, 10); !ok {
				return false
			}
		}
		for len(body) != 0 {
			line, rest, ok := bytes.Cut(body, []byte{'\n'})
			// A fully expanded IPv6 address, slash and three prefix digits.
			if !ok || len(line) == 0 || len(line) > 43 {
				return false
			}
			value := string(line)
			// This is the shared public-address and prefix-width check.
			// Host-specific protections must still run before activation.
			canonical, ipv4, err := utils.CanonicalFirewallNetworkEntry(value, utils.FirewallNetworkPolicy{})
			if err != nil || canonical != value || ipv4 != (parts[i].Family == "ipv4") {
				return false
			}
			network, err := parseFeedNetwork(value)
			if err != nil || (previous.IsValid() && (!previous.Addr().Less(network.Addr()) || previous.Overlaps(network))) {
				return false
			}
			// Disjoint prefixes make this an exact membership count.
			// Include every address, including network and broadcast.
			if limit != "" {
				size.SetBit(&zero, network.Addr().BitLen()-network.Bits(), 1)
				if budget.Sub(&budget, &size).Sign() < 0 {
					return false
				}
			}
			// Both lists are disjoint and ordered across IPv4 then IPv6.
			// Advance past exclusions only after proving no intersection.
			for len(protected) != 0 {
				if network.Overlaps(protected[0]) {
					return false
				}
				if !protected[0].Addr().Less(network.Addr()) {
					break
				}
				protected = protected[1:]
			}
			previous, body = network, rest
		}
	}
	return true
}
