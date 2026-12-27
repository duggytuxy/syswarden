package geoip

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

const MaxMindAccessLimit = 4096

// MaxMindAccessCheck is a private review of the country layer only.
// The digests identify the exact policy and required public ingress.
// This result cannot grant access or establish actual reachability.
type MaxMindAccessCheck struct {
	PolicySHA256, RequiredSHA256 [sha256.Size]byte
	RemainingSeconds             int64
}

// CheckMaxMindProtectedAccess requires full address coverage by any enabled
// allow selection and no intersection with the block selection. Supply an
// independent, complete list of public networks that must retain access.
// Keep the policy, generation, preview and required prefixes immutable.
func CheckMaxMindProtectedAccess(review MaxMindReview, limit MaxMindRetentionLimit, required []netip.Prefix, now int64) (MaxMindAccessCheck, error) {
	var empty MaxMindAccessCheck
	if !limit.permits(review.Policy, now) || len(required) == 0 || len(required) > MaxMindAccessLimit {
		return empty, errors.New("invalid MaxMind access scope or retention limit")
	}
	fresh, err := review.Preview.Revalidate(review.Generation, review.Policy, review.ReviewedAt, now)
	if err != nil {
		return empty, err
	}
	remaining := min(review.Policy.MaxAgeSeconds-fresh.AgeSeconds, limit.DeleteBy-now)
	return checkMaxMindProtectedNetworks(fresh, required, remaining)
}

// The caller has revalidated the complete projection, its lifetime and the
// size of the required set. Do not decode a second generation for access.
func checkMaxMindProtectedNetworks(fresh MaxMindCountryPreview, required []netip.Prefix, remaining int64) (MaxMindAccessCheck, error) {
	digest, err := protectedCountryDigest(fresh.Allow, fresh.Block, required)
	if err != nil {
		return MaxMindAccessCheck{}, err
	}
	return MaxMindAccessCheck{
		PolicySHA256: fresh.PolicySHA256, RequiredSHA256: digest,
		RemainingSeconds: remaining,
	}, nil
}

// Both providers use canonical, disjoint networks. Compare the same
// bounded public access list in each direction without changing it.
func protectedCountryDigest(allow, block MaxMindCountrySet, required []netip.Prefix) ([sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	prefixes := slices.Clone(required)
	sortPrefixes(prefixes)
	var ipv4, ipv6 []string
	hash := sha256.New()
	fmt.Fprintln(hash, "syswarden.maxmind-access.v1")
	for i, p := range prefixes {
		raw := p.String()
		if _, err := parsePublicPrefix(raw, p.Addr().Is4()); err != nil || i > 0 && prefixes[i-1].Overlaps(p) {
			return empty, errors.New("invalid or overlapping protected public network")
		}
		fmt.Fprintln(hash, raw)
		if p.Addr().Is4() {
			ipv4 = append(ipv4, raw)
		} else {
			ipv6 = append(ipv6, raw)
		}
	}
	for _, family := range []struct{ required, allow, block []string }{
		{ipv4, allow.IPv4, block.IPv4},
		{ipv6, allow.IPv6, block.IPv6},
	} {
		if len(family.required) == 0 {
			continue
		}
		if _, intersects := compareAddressCoverage(family.required, family.block); intersects {
			return empty, errors.New("country block intersects protected access")
		}
		if len(allow.Countries) != 0 && addressChanges(family.required, family.allow).Removed != "0" {
			return empty, errors.New("country allow does not cover protected access")
		}
	}
	return [sha256.Size]byte(hash.Sum(nil)), nil
}
