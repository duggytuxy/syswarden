package geoip

import (
	"net/netip"
	"testing"
)

func TestMaxMindCountryAddressChanges(t *testing.T) {
	for _, tc := range []struct {
		before, after []string
		want          AddressChanges
	}{
		{nil, nil, AddressChanges{"0", "0"}},
		{[]string{"1.1.1.0/24"}, []string{"1.1.1.0/25", "1.1.1.128/25"}, AddressChanges{"0", "0"}},
		{[]string{"1.1.1.0/24"}, []string{"1.1.1.128/25", "1.1.2.0/24"}, AddressChanges{"256", "128"}},
		{[]string{"1.1.1.1/32", "1.1.2.0/24"}, []string{"1.1.1.1/32", "1.1.2.1/32"}, AddressChanges{"0", "255"}},
		{[]string{"2400:1::/32"}, []string{"2400:1::1/128"}, AddressChanges{"0", "79228162514264337593543950335"}},
	} {
		if got := addressChanges(tc.before, tc.after); got != tc.want {
			t.Fatalf("unexpected coverage change %v, want %v", got, tc.want)
		}
		if got := addressChanges(tc.after, tc.before); got != (AddressChanges{tc.want.Removed, tc.want.Added}) {
			t.Fatalf("asymmetric coverage change %v", got)
		}
	}
}

func TestMaxMindCountrySwitch(t *testing.T) {
	// Exercise a snapshot with an IPv4-only selection and an empty selection.
	allow, err := Select("kp")
	if err != nil {
		t.Fatal(err)
	}
	block, err := Select("bv")
	if err != nil {
		t.Fatal(err)
	}
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		g, p := syntheticMaxMind(t, edition)
		p.AllowCountries, p.BlockCountries = " KP,kp ", "bv"
		g.Networks = []MaxMindCountryNetwork{
			{Network: netip.MustParsePrefix("175.45.176.0/23"), Country: "KP"},
			{Network: netip.MustParsePrefix("175.45.178.0/24"), Country: "KP"},
			{Network: netip.MustParsePrefix("175.45.179.0/24"), Country: "BV"},
			{Network: netip.MustParsePrefix("2400:1::/32"), Country: "KP"},
			{Network: netip.MustParsePrefix("2400:2::1/128"), Country: "BV"},
		}
		candidate := syntheticMaxMindReview(t, g, p)
		at := candidate.ReviewedAt + 1
		limit := MaxMindRetentionLimit{candidate.Policy.GenerationSHA256, at + 2}
		want := MaxMindSwitch{
			EmbeddedSnapshot: wantSnapshotID, TargetPolicy: candidate.Preview.PolicySHA256, TargetRemainingSeconds: 2,
			AllowIPv4: AddressChanges{"0", "256"}, AllowIPv6: AddressChanges{"79228162514264337593543950336", "0"},
			BlockIPv4: AddressChanges{"256", "0"}, BlockIPv6: AddressChanges{"1", "0"},
		}
		if got, err := CompareEmbeddedMaxMind(allow, block, candidate, limit, at); err != nil || got != want {
			t.Fatal("incorrect switch comparison", got, err)
		}
		reject := func(a, b Selection, l MaxMindRetentionLimit, now int64) {
			t.Helper()
			if got, err := CompareEmbeddedMaxMind(a, b, candidate, l, now); err == nil || got != (MaxMindSwitch{}) {
				t.Fatal("inconsistent switch evidence returned a comparison")
			}
		}
		reject(block, allow, limit, at)
		reject(allow, Selection{}, limit, at)
		edited := allow
		edited.IPv4 = []string{"invalid"}
		reject(edited, block, limit, at)
		reject(allow, block, limit, limit.DeleteBy)
		reject(allow, block, MaxMindRetentionLimit{DeleteBy: at + 1}, at)
		limit.DeleteBy += p.MaxAgeSeconds
		reject(allow, block, limit, g.BuildEpoch+p.MaxAgeSeconds)
		candidate.Preview.Block.IPv6[0] = "invalid"
		reject(allow, block, limit, at)
	}
}
