package geoip

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"net/netip"
	"slices"
	"strings"
)

// MaxMindCountryNetwork represents one decoded, disjoint MMDB network.
// Only Country comes from country.iso_code. The other fields are provenance.
type MaxMindCountryNetwork struct {
	Network            netip.Prefix
	Country            string
	RegisteredCountry  string
	RepresentedCountry string
}

// MaxMindCountryGeneration is a projection provided by a trusted decoder.
// This offline review cannot establish the origin or completeness of its input.
type MaxMindCountryGeneration struct {
	DatabaseType   string
	BuildEpoch     int64
	DatabaseSHA256 [sha256.Size]byte
	Networks       []MaxMindCountryNetwork
}

// MaxMindCountryPolicy pins a reviewed projection independently of the input.
// An empty string explicitly disables that direction.
type MaxMindCountryPolicy struct {
	Edition          string
	GenerationSHA256 [sha256.Size]byte
	MaxAgeSeconds    int64
	AllowCountries   string
	BlockCountries   string
}

// MaxMindCountrySet is review data. It carries no embedded snapshot authority.
type MaxMindCountrySet struct {
	Countries []string
	IPv4      []string
	IPv6      []string
}

// MaxMindCountryPreview describes a candidate only. No state is installed.
type MaxMindCountryPreview struct {
	Edition          string
	BuildEpoch       int64
	AgeSeconds       int64
	DatabaseSHA256   [sha256.Size]byte
	GenerationSHA256 [sha256.Size]byte
	PolicySHA256     [sha256.Size]byte
	Allow            MaxMindCountrySet
	Block            MaxMindCountrySet
	UnlocatedIPv4    int
	UnlocatedIPv6    int
}

const (
	maxMindCountryListBytes = 1024
	maxMindReviewAgeSeconds = 7 * 24 * 60 * 60
)

func maxMindCountries() map[string]country {
	codes := make(map[string]country)
	for code := range strings.FieldsSeq(iso3166Alpha2) {
		codes[code] = country{}
	}
	return codes
}

// Digest identifies a validated projection, independent of traversal order.
// A pin supplied by the same untrusted source would not authenticate any data.
func (g MaxMindCountryGeneration) Digest() ([sha256.Size]byte, error) {
	_, digest, err := g.canonical(maxMindCountries())
	return digest, err
}

// The local MMDB walk and the independent projection must use the same
// ordered encoding, including unselected networks and missing locations.
func countryGenerationHash(edition string, epoch int64, source [sha256.Size]byte) hash.Hash {
	h := sha256.New()
	fmt.Fprintf(h, "syswarden.maxmind-generation.v1\n%s\n%d\n%x\n", edition, epoch, source)
	return h
}

func (row MaxMindCountryNetwork) writeDigest(h hash.Hash) {
	fmt.Fprintf(h, "%s,%s,%s,%s\n", row.Network, row.Country, row.RegisteredCountry, row.RepresentedCountry)
}

func (g MaxMindCountryGeneration) canonical(codes map[string]country) ([]MaxMindCountryNetwork, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if g.DatabaseType != "GeoLite2-Country" && g.DatabaseType != "GeoIP2-Country" {
		return nil, zero, errors.New("unsupported MaxMind country database type")
	}
	if g.BuildEpoch <= 0 || g.DatabaseSHA256 == zero {
		return nil, zero, errors.New("missing MaxMind generation identity")
	}
	if len(g.Networks) == 0 || len(g.Networks) > 2*maximumSnapshotPrefixesPerFamily {
		return nil, zero, errors.New("invalid MaxMind network count")
	}
	rows := slices.Clone(g.Networks)
	slices.SortFunc(rows, func(a, b MaxMindCountryNetwork) int {
		return comparePrefixes(a.Network, b.Network)
	})

	h := countryGenerationHash(g.DatabaseType, g.BuildEpoch, g.DatabaseSHA256)
	globalIPv6 := netip.MustParsePrefix("2000::/3")
	var ipv4, ipv6 int
	for i, row := range rows {
		p := row.Network
		if _, err := parsePublicPrefix(p.String(), p.Addr().Is4()); err != nil {
			return nil, zero, errors.New("invalid or non-public MaxMind network")
		}
		if p.Addr().Is6() && (p.Bits() < globalIPv6.Bits() || !globalIPv6.Contains(p.Addr())) {
			return nil, zero, errors.New("MaxMind network outside the reviewed IPv6 range")
		}
		if i > 0 && rows[i-1].Network.Overlaps(p) {
			return nil, zero, errors.New("overlapping MaxMind networks")
		}
		if p.Addr().Is4() {
			ipv4++
		} else {
			ipv6++
		}
		if ipv4 > maximumSnapshotPrefixesPerFamily || ipv6 > maximumSnapshotPrefixesPerFamily {
			return nil, zero, errors.New("MaxMind generation exceeds the network limit per family")
		}
		for _, code := range []string{row.Country, row.RegisteredCountry, row.RepresentedCountry} {
			if code == "" {
				continue
			}
			if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
				return nil, zero, errors.New("invalid MaxMind country code")
			}
			if _, ok := codes[strings.ToLower(code)]; !ok {
				return nil, zero, errors.New("unsupported MaxMind country code")
			}
		}
		row.writeDigest(h)
	}
	return rows, [sha256.Size]byte(h.Sum(nil)), nil
}

func maxMindSelection(raw string, codes map[string]country) (MaxMindCountrySet, error) {
	if len(raw) > maxMindCountryListBytes || strings.IndexFunc(raw, func(r rune) bool { return r > 127 }) >= 0 {
		return MaxMindCountrySet{}, errors.New("invalid MaxMind country list length or encoding")
	}
	countries, err := normalizeCountryCodes(raw, codes)
	if err != nil || (raw != "" && len(countries) == 0) {
		return MaxMindCountrySet{}, errors.New("invalid MaxMind country selection")
	}
	return MaxMindCountrySet{Countries: countries}, nil
}

// PreviewMaxMindCountryPolicy evaluates both directions against one generation.
// now is supplied in UTC Unix seconds. All errors discard the entire preview.
func PreviewMaxMindCountryPolicy(g MaxMindCountryGeneration, policy MaxMindCountryPolicy, now int64) (MaxMindCountryPreview, error) {
	var empty MaxMindCountryPreview
	if policy.Edition != g.DatabaseType {
		return empty, errors.New("MaxMind country edition mismatch")
	}
	if policy.MaxAgeSeconds <= 0 || policy.MaxAgeSeconds > maxMindReviewAgeSeconds ||
		g.BuildEpoch <= 0 || now < g.BuildEpoch || now-g.BuildEpoch >= policy.MaxAgeSeconds {
		return empty, errors.New("invalid MaxMind generation age or review deadline")
	}

	codes := maxMindCountries()
	allow, err := maxMindSelection(policy.AllowCountries, codes)
	if err != nil {
		return empty, err
	}
	block, err := maxMindSelection(policy.BlockCountries, codes)
	if err != nil {
		return empty, err
	}
	targets := make(map[string]*MaxMindCountrySet)
	for _, set := range []*MaxMindCountrySet{&allow, &block} {
		for _, code := range set.Countries {
			if targets[code] != nil {
				return empty, errors.New("MaxMind country selected for both allow and block")
			}
			targets[code] = set
		}
	}
	if len(targets) == 0 {
		return empty, errors.New("empty MaxMind country policy")
	}

	rows, digest, err := g.canonical(codes)
	if err != nil {
		return empty, err
	}
	if digest != policy.GenerationSHA256 {
		return empty, errors.New("MaxMind country generation pin mismatch")
	}

	result := MaxMindCountryPreview{
		Edition:          g.DatabaseType,
		BuildEpoch:       g.BuildEpoch,
		AgeSeconds:       now - g.BuildEpoch,
		DatabaseSHA256:   g.DatabaseSHA256,
		GenerationSHA256: digest,
	}
	seen4 := make(map[string]bool)
	seen6 := make(map[string]bool)
	for _, row := range rows {
		ipv4 := row.Network.Addr().Is4()
		if row.Country == "" {
			if ipv4 {
				result.UnlocatedIPv4++
			} else {
				result.UnlocatedIPv6++
			}
			continue
		}
		code := strings.ToLower(row.Country)
		target := targets[code]
		if target == nil {
			continue
		}
		family, seen := &target.IPv6, seen6
		if ipv4 {
			family, seen = &target.IPv4, seen4
		}
		if len(*family) >= maximumSelectionPrefixesPerFamily {
			return empty, errors.New("MaxMind country selection exceeds the network limit per family")
		}
		*family = append(*family, row.Network.String())
		seen[code] = true
	}
	for code := range targets {
		if !seen4[code] || !seen6[code] {
			return empty, errors.New("incomplete dual-stack MaxMind country selection")
		}
	}

	result.Allow, result.Block = allow, block
	h := sha256.New()
	fmt.Fprintf(h, "syswarden.maxmind-policy.v1\n%x\n%d\n", digest, policy.MaxAgeSeconds)
	for _, set := range []MaxMindCountrySet{allow, block} {
		fmt.Fprintln(h, strings.Join(set.Countries, ","))
		for _, family := range [][]string{set.IPv4, set.IPv6} {
			fmt.Fprintln(h, len(family))
			for _, prefix := range family {
				fmt.Fprintln(h, prefix)
			}
		}
	}
	result.PolicySHA256 = [sha256.Size]byte(h.Sum(nil))
	return result, nil
}

// Revalidate recomputes both directions from the independently pinned inputs.
// Supply the original review time and the current time in UTC Unix seconds.
// A digest copied from a preview cannot attest its mutable slices or counters.
func (p MaxMindCountryPreview) Revalidate(g MaxMindCountryGeneration, policy MaxMindCountryPolicy, reviewedAt, now int64) (MaxMindCountryPreview, error) {
	var empty MaxMindCountryPreview
	if reviewedAt < g.BuildEpoch || reviewedAt > now {
		return empty, errors.New("invalid MaxMind review time")
	}
	fresh, err := PreviewMaxMindCountryPolicy(g, policy, now)
	if err != nil {
		return empty, err
	}
	if p.Edition != fresh.Edition || p.BuildEpoch != fresh.BuildEpoch || p.AgeSeconds != reviewedAt-fresh.BuildEpoch ||
		p.DatabaseSHA256 != fresh.DatabaseSHA256 || p.GenerationSHA256 != fresh.GenerationSHA256 || p.PolicySHA256 != fresh.PolicySHA256 ||
		p.UnlocatedIPv4 != fresh.UnlocatedIPv4 || p.UnlocatedIPv6 != fresh.UnlocatedIPv6 ||
		!p.Allow.equal(fresh.Allow) || !p.Block.equal(fresh.Block) {
		return empty, errors.New("MaxMind country preview changed since review")
	}
	return fresh, nil
}

func (s MaxMindCountrySet) equal(other MaxMindCountrySet) bool {
	return slices.Equal(s.Countries, other.Countries) && slices.Equal(s.IPv4, other.IPv4) && slices.Equal(s.IPv6, other.IPv6)
}

// MaxMindReview binds a saved candidate to independently retained inputs.
// Hold these inputs immutable while comparing generations.
type MaxMindReview struct {
	Generation MaxMindCountryGeneration
	Policy     MaxMindCountryPolicy
	Preview    MaxMindCountryPreview
	ReviewedAt int64
}

// PrefixChanges counts exact prefix entries. A split can change the counts
// without changing address coverage.
type PrefixChanges struct{ Added, Removed int }

// MaxMindRefresh is an offline comparison with no activation authority.
type MaxMindRefresh struct {
	PreviousPolicy, NextPolicy                 [sha256.Size]byte
	AllowIPv4, AllowIPv6, BlockIPv4, BlockIPv6 PrefixChanges
}

// CompareMaxMindRefresh compares a forward database refresh under unchanged
// operator choices. A rollback or policy change needs separate review.
func CompareMaxMindRefresh(previous, next MaxMindReview, now int64) (MaxMindRefresh, error) {
	if next.ReviewedAt < previous.ReviewedAt || next.Generation.BuildEpoch <= previous.Generation.BuildEpoch {
		return MaxMindRefresh{}, errors.New("inconsistent MaxMind country refresh")
	}
	return compareMaxMindPolicies(previous, next, now, now)
}

func compareMaxMindPolicies(previous, next MaxMindReview, previousAt, now int64) (MaxMindRefresh, error) {
	if next.Generation.DatabaseSHA256 == previous.Generation.DatabaseSHA256 ||
		previous.Policy.Edition != next.Policy.Edition || previous.Policy.MaxAgeSeconds != next.Policy.MaxAgeSeconds {
		return MaxMindRefresh{}, errors.New("inconsistent MaxMind country refresh")
	}
	a, err := previous.Preview.Revalidate(previous.Generation, previous.Policy, previous.ReviewedAt, previousAt)
	if err != nil {
		return MaxMindRefresh{}, err
	}
	b, err := next.Preview.Revalidate(next.Generation, next.Policy, next.ReviewedAt, now)
	if err != nil {
		return MaxMindRefresh{}, err
	}
	if !slices.Equal(a.Allow.Countries, b.Allow.Countries) || !slices.Equal(a.Block.Countries, b.Block.Countries) {
		return MaxMindRefresh{}, errors.New("MaxMind country selection changed during refresh")
	}
	return MaxMindRefresh{
		PreviousPolicy: a.PolicySHA256, NextPolicy: b.PolicySHA256,
		AllowIPv4: prefixChanges(a.Allow.IPv4, b.Allow.IPv4), AllowIPv6: prefixChanges(a.Allow.IPv6, b.Allow.IPv6),
		BlockIPv4: prefixChanges(a.Block.IPv4, b.Block.IPv4), BlockIPv6: prefixChanges(a.Block.IPv6, b.Block.IPv6),
	}, nil
}

func prefixChanges(before, after []string) PrefixChanges {
	// Both selections have already passed uniqueness and size checks.
	old := make(map[string]struct{}, len(before))
	for _, p := range before {
		old[p] = struct{}{}
	}
	common := 0
	for _, p := range after {
		if _, ok := old[p]; ok {
			common++
		}
	}
	return PrefixChanges{Added: len(after) - common, Removed: len(before) - common}
}
