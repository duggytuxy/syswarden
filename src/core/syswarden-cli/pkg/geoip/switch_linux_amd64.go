package geoip

import (
	"crypto/sha256"
	"errors"
	"math/big"
	"net/netip"
	"slices"
)

// AddressChanges uses decimal strings so even a large IPv6 change is exact.
// Counts refer to set membership, including network and broadcast addresses.
type AddressChanges struct{ Added, Removed string }

// CountryTransitions counts only direct changes of policy for the same
// addresses. New allocations and addresses leaving both lists do not count.
type CountryTransitions struct {
	AllowToBlockIPv4, AllowToBlockIPv6 string
	BlockToAllowIPv4, BlockToAllowIPv6 string
}

func (c CountryTransitions) reverse() CountryTransitions {
	return CountryTransitions{
		AllowToBlockIPv4: c.BlockToAllowIPv4, AllowToBlockIPv6: c.BlockToAllowIPv6,
		BlockToAllowIPv4: c.AllowToBlockIPv4, BlockToAllowIPv6: c.AllowToBlockIPv6,
	}
}

// MaxMindSwitch compares the embedded allocation snapshot with a reviewed
// location policy. It carries no installable data or activation authority.
type MaxMindSwitch struct {
	Transitions                                CountryTransitions `json:"-"`
	EmbeddedSnapshot                           string
	TargetPolicy                               [sha256.Size]byte
	TargetRemainingSeconds                     int64
	AllowIPv4, AllowIPv6, BlockIPv4, BlockIPv6 AddressChanges
}

// CompareEmbeddedMaxMind requires independently retained embedded selections
// for the same countries, including Select("") for a disabled direction.
// Check the deletion limit before reading any retained projection.
func CompareEmbeddedMaxMind(allow, block Selection, candidate MaxMindReview, limit MaxMindRetentionLimit, now int64) (MaxMindSwitch, error) {
	if !limit.permits(candidate.Policy, now) {
		return MaxMindSwitch{}, errors.New("invalid MaxMind switch retention limit")
	}
	p := candidate.Policy
	fresh, err := candidate.Preview.Revalidate(candidate.Generation, p, candidate.ReviewedAt, now)
	if err != nil {
		return MaxMindSwitch{}, err
	}
	left := min(p.MaxAgeSeconds-fresh.AgeSeconds, limit.DeleteBy-now)
	return compareEmbeddedSelections(allow, block, p, fresh, left)
}

// Both callers revalidate the entire candidate first. Rebuild both embedded
// directions and compute the differences while the review inputs are held.
func compareEmbeddedSelections(allow, block Selection, p MaxMindCountryPolicy, fresh MaxMindCountryPreview, left int64) (MaxMindSwitch, error) {
	before := func(saved Selection, countries string) (Selection, bool) {
		current, err := Select(countries)
		return current, err == nil && saved.SnapshotID == current.SnapshotID &&
			slices.Equal(saved.Countries, current.Countries) && slices.Equal(saved.IPv4, current.IPv4) &&
			slices.Equal(saved.IPv6, current.IPv6)
	}
	a, ok := before(allow, p.AllowCountries)
	if !ok {
		return MaxMindSwitch{}, errors.New("embedded country allow selection changed")
	}
	b, ok := before(block, p.BlockCountries)
	if !ok {
		return MaxMindSwitch{}, errors.New("embedded country block selection changed")
	}
	return MaxMindSwitch{
		Transitions:            measureMoves(a.IPv4, a.IPv6, b.IPv4, b.IPv6, fresh),
		EmbeddedSnapshot:       a.SnapshotID,
		TargetPolicy:           fresh.PolicySHA256,
		TargetRemainingSeconds: left,
		AllowIPv4:              addressChanges(a.IPv4, fresh.Allow.IPv4),
		AllowIPv6:              addressChanges(a.IPv6, fresh.Allow.IPv6),
		BlockIPv4:              addressChanges(b.IPv4, fresh.Block.IPv4),
		BlockIPv6:              addressChanges(b.IPv6, fresh.Block.IPv6),
	}, nil
}

func addressChanges(before, after []string) AddressChanges {
	changes, _ := compareAddressCoverage(before, after)
	return changes
}

func sharedAddresses(before, after []string) string {
	_, shared := measureAddressCoverage(before, after)
	return shared.String()
}

func compareAddressCoverage(before, after []string) (AddressChanges, bool) {
	changes, shared := measureAddressCoverage(before, after)
	return changes, shared.Sign() != 0
}

// Both private selections are canonical and disjoint within each family.
// Intersect them in one pass. For overlapping CIDRs advance only the more
// specific prefix so a split or merge cannot inflate the change count.
// The second result counts addresses belonging to both lists.
func measureAddressCoverage(before, after []string) (AddressChanges, *big.Int) {
	var old, next, shared, size, zero big.Int
	count := func(total *big.Int, p netip.Prefix) {
		size.SetBit(&zero, p.Addr().BitLen()-p.Bits(), 1)
		total.Add(total, &size)
	}
	pop := func(items *[]string, total *big.Int) netip.Prefix {
		if len(*items) == 0 {
			return netip.Prefix{}
		}
		p := netip.MustParsePrefix((*items)[0])
		*items = (*items)[1:]
		count(total, p)
		return p
	}
	a, b := pop(&before, &old), pop(&after, &next)
	for a.IsValid() || b.IsValid() {
		switch {
		case !a.IsValid():
			b = pop(&after, &next)
		case !b.IsValid():
			a = pop(&before, &old)
		case a.Contains(b.Addr()) && a.Bits() <= b.Bits():
			count(&shared, b)
			b = pop(&after, &next)
		case b.Contains(a.Addr()):
			count(&shared, a)
			a = pop(&before, &old)
		case a.Addr().Less(b.Addr()):
			a = pop(&before, &old)
		default:
			b = pop(&after, &next)
		}
	}
	return AddressChanges{Added: next.Sub(&next, &shared).String(), Removed: old.Sub(&old, &shared).String()}, &shared
}

func measureMoves(allow4, allow6, block4, block6 []string, fresh MaxMindCountryPreview) CountryTransitions {
	return CountryTransitions{
		AllowToBlockIPv4: sharedAddresses(allow4, fresh.Block.IPv4),
		AllowToBlockIPv6: sharedAddresses(allow6, fresh.Block.IPv6),
		BlockToAllowIPv4: sharedAddresses(block4, fresh.Allow.IPv4),
		BlockToAllowIPv6: sharedAddresses(block6, fresh.Allow.IPv6),
	}
}
