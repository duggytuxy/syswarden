package feedreview

import (
	"bytes"
	"net/netip"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/utils"
)

const maxFeedNetworks = 250000

// Require one LF-terminated, numerically ordered sequence per family. Check
// the total count before parsing any lines. Size, digest, family order and
// nonempty parts have already been checked by the signed packet reader.
func validFeedNetworks(parts []v5.FeedPart, data [][]byte, remaining int, protected []netip.Prefix) bool {
	if len(data) == 0 || len(parts) != len(data) {
		return false
	}
	for _, body := range data {
		remaining -= bytes.Count(body, []byte{'\n'})
		if len(body) == 0 || remaining < 0 {
			return false
		}
	}
	for i, body := range data {
		var previous netip.Prefix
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
			var network netip.Prefix
			if bytes.IndexByte(line, '/') >= 0 {
				network, err = netip.ParsePrefix(value)
			} else {
				var addr netip.Addr
				addr, err = netip.ParseAddr(value)
				network = netip.PrefixFrom(addr, addr.BitLen())
			}
			if err != nil || (previous.IsValid() && (!previous.Addr().Less(network.Addr()) || previous.Overlaps(network))) {
				return false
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
