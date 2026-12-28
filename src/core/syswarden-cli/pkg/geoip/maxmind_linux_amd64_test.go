package geoip

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func syntheticCountryRows(epoch int64) []MaxMindCountryNetwork {
	prefix := netip.MustParsePrefix
	rows := []MaxMindCountryNetwork{
		{Network: prefix("2400:2::/32"), Country: "FR", RegisteredCountry: "DE"},
		{Network: prefix("1.2.0.0/16"), Country: "DE", RepresentedCountry: "FR"},
		{Network: prefix("1.4.0.0/16"), RegisteredCountry: "FR", RepresentedCountry: "DE"},
		{Network: prefix("2400:1::/32"), Country: "DE", RepresentedCountry: "FR"},
		{Network: prefix("1.3.0.0/16"), Country: "FR", RegisteredCountry: "DE"},
		{Network: prefix("2400:3::/32"), RegisteredCountry: "DE", RepresentedCountry: "FR"},
		{Network: prefix("1.1.0.0/16"), Country: "FR"},
		{Network: prefix("1.5.0.0/16"), Country: "IT"},
	}
	if epoch == 1_800_000_060 {
		rows[4].Country = "DE"
		rows[3].Network = netip.MustParsePrefix("2400:4::/32")
	}
	return rows
}

func syntheticMaxMind(t testing.TB, edition string) (MaxMindCountryGeneration, MaxMindCountryPolicy) {
	t.Helper()
	g := MaxMindCountryGeneration{
		DatabaseType:   edition,
		BuildEpoch:     1_800_000_000,
		DatabaseSHA256: sha256.Sum256([]byte(syntheticCountryFile(edition, 1_800_000_000))),
		Networks:       syntheticCountryRows(1_800_000_000),
	}
	pin, err := g.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return g, MaxMindCountryPolicy{
		Edition:          edition,
		GenerationSHA256: pin,
		MaxAgeSeconds:    3600,
		AllowCountries:   " FR,fr ",
		BlockCountries:   "de",
	}
}

func TestMaxMindCountryPreview(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			g, policy := syntheticMaxMind(t, edition)
			input := slices.Clone(g.Networks)
			now := g.BuildEpoch + policy.MaxAgeSeconds - 1
			got, err := PreviewMaxMindCountryPolicy(g, policy, now)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(input, g.Networks) {
				t.Fatal("preview modified caller-owned networks")
			}
			allow := MaxMindCountrySet{
				Countries: []string{"fr"},
				IPv4:      []string{"1.1.0.0/16", "1.3.0.0/16"},
				IPv6:      []string{"2400:2::/32"},
			}
			block := MaxMindCountrySet{
				Countries: []string{"de"},
				IPv4:      []string{"1.2.0.0/16"},
				IPv6:      []string{"2400:1::/32"},
			}
			if !reflect.DeepEqual(got.Allow, allow) || !reflect.DeepEqual(got.Block, block) ||
				got.UnlocatedIPv4 != 1 || got.UnlocatedIPv6 != 1 {
				t.Fatalf("incorrect located-country policy: %+v", got)
			}
			if got.Edition != edition || got.BuildEpoch != g.BuildEpoch || got.AgeSeconds != 3599 ||
				got.DatabaseSHA256 != g.DatabaseSHA256 || got.GenerationSHA256 != policy.GenerationSHA256 {
				t.Fatal("inconsistent generation metadata")
			}

			slices.Reverse(g.Networks)
			policy.AllowCountries = "fr"
			reversed, err := PreviewMaxMindCountryPolicy(g, policy, now)
			if err != nil || !reflect.DeepEqual(got, reversed) {
				t.Fatalf("preview depends on order or country list spelling: %v", err)
			}
			reversed.Allow.IPv4[0] = ""
			reversed.Block.Countries[0] = ""
			if !reflect.DeepEqual(got.Allow, allow) || !reflect.DeepEqual(got.Block, block) {
				t.Fatal("preview results share mutable state")
			}
			policy.AllowCountries, policy.BlockCountries = policy.BlockCountries, policy.AllowCountries
			swapped, err := PreviewMaxMindCountryPolicy(g, policy, now)
			if err != nil || !reflect.DeepEqual(swapped.Allow, block) || !reflect.DeepEqual(swapped.Block, allow) ||
				swapped.GenerationSHA256 != got.GenerationSHA256 || swapped.PolicySHA256 == got.PolicySHA256 {
				t.Fatalf("policy digest failed to distinguish allow from block: %v", err)
			}
		})
	}
	if SnapshotID() != wantSnapshotID {
		t.Fatal("offline review changed the embedded provider identity")
	}
}

func TestMaxMindCountrySingleDirection(t *testing.T) {
	g, policy := syntheticMaxMind(t, "GeoLite2-Country")
	policy.AllowCountries, policy.BlockCountries = "fr DE", ""
	allowed, err := PreviewMaxMindCountryPolicy(g, policy, g.BuildEpoch)
	if err != nil {
		t.Fatal(err)
	}
	policy.AllowCountries, policy.BlockCountries = "", "DE,FR"
	blocked, err := PreviewMaxMindCountryPolicy(g, policy, g.BuildEpoch)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(allowed.Allow, blocked.Block) || !reflect.DeepEqual(allowed.Block, blocked.Allow) ||
		len(allowed.Block.IPv4)+len(allowed.Block.IPv6) != 0 ||
		!slices.Equal(allowed.Allow.Countries, []string{"de", "fr"}) {
		t.Fatal("single-direction preview mixed the selected countries")
	}
	assertSelectionFamily(t, allowed.Allow.IPv4, true)
	assertSelectionFamily(t, allowed.Allow.IPv6, false)
}

func rejectMaxMind(t *testing.T, g MaxMindCountryGeneration, p MaxMindCountryPolicy, now int64) {
	t.Helper()
	got, err := PreviewMaxMindCountryPolicy(g, p, now)
	if err == nil || !reflect.DeepEqual(got, MaxMindCountryPreview{}) {
		t.Fatalf("expected rejection without partial policy, got %+v and %v", got, err)
	}
	if strings.Contains(err.Error(), "sensitive") {
		t.Fatal("diagnostic echoed invalid input")
	}
}

func TestMaxMindCountryPolicyFailures(t *testing.T) {
	g, policy := syntheticMaxMind(t, "GeoLite2-Country")
	rejectMaxMind(t, g, policy, g.BuildEpoch-1)
	rejectMaxMind(t, g, policy, g.BuildEpoch+policy.MaxAgeSeconds)
	for name, change := range map[string]func(*MaxMindCountryPolicy){
		"wrong edition":      func(p *MaxMindCountryPolicy) { p.Edition = "GeoIP2-Country" },
		"no digest":          func(p *MaxMindCountryPolicy) { p.GenerationSHA256 = [sha256.Size]byte{} },
		"no deadline":        func(p *MaxMindCountryPolicy) { p.MaxAgeSeconds = 0 },
		"excessive deadline": func(p *MaxMindCountryPolicy) { p.MaxAgeSeconds = maxMindReviewAgeSeconds + 1 },
		"empty":              func(p *MaxMindCountryPolicy) { p.AllowCountries, p.BlockCountries = "", "" },
		"empty direction":    func(p *MaxMindCountryPolicy) { p.AllowCountries = " , " },
		"ambiguous":          func(p *MaxMindCountryPolicy) { p.BlockCountries = "FR,DE" },
		"unknown":            func(p *MaxMindCountryPolicy) { p.AllowCountries = "zz" },
		"invalid":            func(p *MaxMindCountryPolicy) { p.BlockCountries = "sensitive" },
		"oversized":          func(p *MaxMindCountryPolicy) { p.AllowCountries = strings.Repeat("fr,", 342) },
		"absent country":     func(p *MaxMindCountryPolicy) { p.BlockCountries = "de,gb" },
		"one missing family": func(p *MaxMindCountryPolicy) { p.AllowCountries = "fr,it" },
	} {
		t.Run(name, func(t *testing.T) {
			p := policy
			change(&p)
			rejectMaxMind(t, g, p, g.BuildEpoch)
		})
	}
}

func TestMaxMindCountryRejectsInvalidProjection(t *testing.T) {
	for name, change := range map[string]func(*MaxMindCountryGeneration){
		"wrong type":       func(g *MaxMindCountryGeneration) { g.DatabaseType = "GeoIP2-City" },
		"no time":          func(g *MaxMindCountryGeneration) { g.BuildEpoch = 0 },
		"no source":        func(g *MaxMindCountryGeneration) { g.DatabaseSHA256 = [sha256.Size]byte{} },
		"empty":            func(g *MaxMindCountryGeneration) { g.Networks = nil },
		"unknown code":     func(g *MaxMindCountryGeneration) { g.Networks[7].Country = "ZZ" },
		"invalid code":     func(g *MaxMindCountryGeneration) { g.Networks[0].Country = "fr" },
		"invalid metadata": func(g *MaxMindCountryGeneration) { g.Networks[0].RegisteredCountry = "sensitive" },
		"invalid prefix":   func(g *MaxMindCountryGeneration) { g.Networks[1].Network = netip.Prefix{} },
		"duplicate":        func(g *MaxMindCountryGeneration) { g.Networks[0] = g.Networks[1] },
	} {
		t.Run(name, func(t *testing.T) {
			g, p := syntheticMaxMind(t, "GeoLite2-Country")
			change(&g)
			p.Edition = g.DatabaseType
			if _, err := g.Digest(); err == nil {
				t.Fatal("invalid projection obtained a generation digest")
			}
			rejectMaxMind(t, g, p, g.BuildEpoch)
		})
	}
	for _, prefix := range []string{
		"0.0.0.0/0", "::/0", "::ffff:1.2.0.0/112", "64:ff9b::/96", "2002::/16", "4000::/2",
		"10.0.0.0/8", "192.175.48.0/20", "2001:db8::/32", "1.3.0.1/16",
		"1.2.1.0/24", "1.4.1.0/24", "2400::/28",
	} {
		t.Run(prefix, func(t *testing.T) {
			g, p := syntheticMaxMind(t, "GeoIP2-Country")
			g.Networks[7].Network = netip.MustParsePrefix(prefix)
			if _, err := g.Digest(); err == nil {
				t.Fatal("unsafe or overlapping unselected network accepted")
			}
			rejectMaxMind(t, g, p, g.BuildEpoch)
		})
	}
}

func TestMaxMindCountryPinCoversWholeGeneration(t *testing.T) {
	for name, change := range map[string]func(*MaxMindCountryGeneration){
		"source":      func(g *MaxMindCountryGeneration) { g.DatabaseSHA256[0] ^= 1 },
		"build":       func(g *MaxMindCountryGeneration) { g.BuildEpoch++ },
		"edition":     func(g *MaxMindCountryGeneration) { g.DatabaseType = "GeoIP2-Country" },
		"network":     func(g *MaxMindCountryGeneration) { g.Networks[7].Network = netip.MustParsePrefix("1.6.0.0/16") },
		"located":     func(g *MaxMindCountryGeneration) { g.Networks[7].Country = "GB" },
		"registered":  func(g *MaxMindCountryGeneration) { g.Networks[2].RegisteredCountry = "GB" },
		"represented": func(g *MaxMindCountryGeneration) { g.Networks[2].RepresentedCountry = "GB" },
	} {
		t.Run(name, func(t *testing.T) {
			g, p := syntheticMaxMind(t, "GeoLite2-Country")
			change(&g)
			p.Edition = g.DatabaseType
			digest, err := g.Digest()
			if err != nil || digest == p.GenerationSHA256 {
				t.Fatalf("generation identity did not change: %v", err)
			}
			rejectMaxMind(t, g, p, g.BuildEpoch)
		})
	}
}

func TestMaxMindCountryRevalidate(t *testing.T) {
	g, policy := syntheticMaxMind(t, "GeoLite2-Country")
	reviewedAt := g.BuildEpoch + 10
	reviewed, err := PreviewMaxMindCountryPolicy(g, policy, reviewedAt)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(g.Networks)
	policy.AllowCountries = "fr"
	now := g.BuildEpoch + policy.MaxAgeSeconds - 1
	fresh, err := reviewed.Revalidate(g, policy, reviewedAt, now)
	if err != nil || fresh.AgeSeconds != now-g.BuildEpoch || reviewed.AgeSeconds != 10 ||
		fresh.PolicySHA256 != reviewed.PolicySHA256 || !reflect.DeepEqual(fresh.Allow, reviewed.Allow) || !reflect.DeepEqual(fresh.Block, reviewed.Block) {
		t.Fatalf("revalidation changed a stable selection: %v", err)
	}
	fresh.Allow.IPv4[0], fresh.Block.Countries[0] = "", ""
	if reviewed.Allow.IPv4[0] == "" || reviewed.Block.Countries[0] == "" {
		t.Fatal("revalidation reused mutable review data")
	}
	for _, times := range [][2]int64{
		{reviewedAt, reviewedAt - 1}, {reviewedAt, now + 1}, {reviewedAt - 1, now}, {g.BuildEpoch - 1, now},
	} {
		got, err := reviewed.Revalidate(g, policy, times[0], times[1])
		if err == nil || !reflect.DeepEqual(got, MaxMindCountryPreview{}) {
			t.Fatal("expired or inconsistent review time returned a selection")
		}
	}
}

func TestMaxMindCountryRevalidateRejectsChanges(t *testing.T) {
	for _, change := range []string{
		"policy", "deadline", "generation", "edition", "build", "age", "database digest", "generation digest", "policy digest",
		"allow country", "allow IPv4", "allow IPv6", "block country", "block IPv4", "block IPv6", "unknown IPv4", "unknown IPv6",
	} {
		t.Run(change, func(t *testing.T) {
			g, policy := syntheticMaxMind(t, "GeoIP2-Country")
			p, err := PreviewMaxMindCountryPolicy(g, policy, g.BuildEpoch)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "policy":
				policy.AllowCountries, policy.BlockCountries = policy.BlockCountries, policy.AllowCountries
			case "deadline":
				policy.MaxAgeSeconds++
			case "generation":
				g.Networks[7].Country = "GB"
			case "edition":
				p.Edition = "GeoLite2-Country"
			case "build":
				p.BuildEpoch++
			case "age":
				p.AgeSeconds++
			case "database digest":
				p.DatabaseSHA256[0] ^= 1
			case "generation digest":
				p.GenerationSHA256[0] ^= 1
			case "policy digest":
				p.PolicySHA256[0] ^= 1
			case "allow country":
				p.Allow.Countries[0] = "de"
			case "allow IPv4":
				slices.Reverse(p.Allow.IPv4)
			case "allow IPv6":
				p.Allow.IPv6 = p.Block.IPv6
			case "block country":
				p.Block.Countries = nil
			case "block IPv4":
				p.Block.IPv4[0] = "sensitive"
			case "block IPv6":
				p.Block.IPv6 = nil
			case "unknown IPv4":
				p.UnlocatedIPv4--
			case "unknown IPv6":
				p.UnlocatedIPv6++
			}
			got, err := p.Revalidate(g, policy, g.BuildEpoch, g.BuildEpoch+1)
			if err == nil || !reflect.DeepEqual(got, MaxMindCountryPreview{}) || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("changed input returned a selection or leaked private data")
			}
		})
	}
}

func BenchmarkMaxMindCountryPreview(b *testing.B) {
	for _, count := range []int{1024, 32768} {
		b.Run(fmt.Sprintf("%d-per-family", count), func(b *testing.B) {
			g, p := syntheticMaxMind(b, "GeoLite2-Country")
			g.Networks = make([]MaxMindCountryNetwork, 0, 2*count)
			for i := range count {
				country := []string{"DE", "FR"}[i%2]
				v4 := netip.AddrFrom4([4]byte{1, 0, byte(i >> 8), byte(i)})
				v6 := netip.AddrFrom16([16]byte{0x24, 0, byte(i >> 8), byte(i)})
				g.Networks = append(g.Networks,
					MaxMindCountryNetwork{Network: netip.PrefixFrom(v4, 32), Country: country},
					MaxMindCountryNetwork{Network: netip.PrefixFrom(v6, 32), Country: country})
			}
			var err error
			p.GenerationSHA256, err = g.Digest()
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := PreviewMaxMindCountryPolicy(g, p, g.BuildEpoch); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func syntheticMaxMindReview(t *testing.T, gen MaxMindCountryGeneration, policy MaxMindCountryPolicy) MaxMindReview {
	t.Helper()
	var err error
	policy.GenerationSHA256, err = gen.Digest()
	if err != nil {
		t.Fatal(err)
	}
	at := gen.BuildEpoch + 100
	preview, err := PreviewMaxMindCountryPolicy(gen, policy, at)
	if err != nil {
		t.Fatal(err)
	}
	return MaxMindReview{gen, policy, preview, at}
}

func syntheticMaxMindRefresh(t *testing.T, edition string) (MaxMindReview, MaxMindReview) {
	t.Helper()
	g, p := syntheticMaxMind(t, edition)
	previous := syntheticMaxMindReview(t, g, p)
	g.BuildEpoch += 60
	g.DatabaseSHA256 = sha256.Sum256([]byte(syntheticCountryFile(edition, g.BuildEpoch)))
	g.Networks = syntheticCountryRows(g.BuildEpoch)
	p.AllowCountries = "fr"
	return previous, syntheticMaxMindReview(t, g, p)
}

func TestMaxMindCountryRefresh(t *testing.T) {
	previous, next := syntheticMaxMindRefresh(t, "GeoLite2-Country")
	g, p := next.Generation, next.Policy
	now := next.ReviewedAt + 1
	got, err := CompareMaxMindRefresh(previous, next, now)
	want := MaxMindRefresh{
		PreviousPolicy: previous.Preview.PolicySHA256, NextPolicy: next.Preview.PolicySHA256,
		AllowIPv4: PrefixChanges{Removed: 1}, BlockIPv4: PrefixChanges{Added: 1}, BlockIPv6: PrefixChanges{Removed: 1, Added: 1},
	}
	if err != nil || got != want {
		t.Fatalf("incorrect refresh counts %+v %v", got, err)
	}
	for _, name := range []string{"backward", "same build", "same file", "expired old", "edited old", "edited new", "policy", "freshness", "clock"} {
		t.Run(name, func(t *testing.T) {
			a, b, at := previous, next, now
			data, selection := g, p
			switch name {
			case "backward":
				a, b = b, a
			case "same build":
				data.BuildEpoch = previous.Generation.BuildEpoch
				b = syntheticMaxMindReview(t, data, selection)
			case "same file":
				data.DatabaseSHA256 = previous.Generation.DatabaseSHA256
				b = syntheticMaxMindReview(t, data, selection)
			case "expired old":
				at = previous.Generation.BuildEpoch + p.MaxAgeSeconds
			case "edited old":
				a.Preview.UnlocatedIPv4++
			case "edited new":
				b.Preview.Block.IPv6 = nil
			case "policy":
				selection.BlockCountries, selection.AllowCountries = "fr", "de"
				b = syntheticMaxMindReview(t, data, selection)
			case "freshness":
				selection.MaxAgeSeconds++
				b = syntheticMaxMindReview(t, data, selection)
			case "clock":
				at = b.ReviewedAt - 1
			}
			if diff, err := CompareMaxMindRefresh(a, b, at); err == nil || diff != (MaxMindRefresh{}) {
				t.Fatal("released partial or unverifiable refresh")
			}
		})
	}
}
