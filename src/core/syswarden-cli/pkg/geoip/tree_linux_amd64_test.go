package geoip

import (
	"crypto/sha256"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestMaxMindCountryTreeBindsEveryRecord(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			g, policy := syntheticMaxMind(t, edition)
			valid := syntheticCountryFile(edition, g.BuildEpoch)
			tree := syntheticTreeSize(valid)
			start := tree + 16
			end := strings.LastIndex(valid, countryMetadataMarker)
			alter := func(edit func([]MaxMindCountryNetwork)) string {
				rows := slices.Clone(g.Networks)
				edit(rows)
				return syntheticMMDB(edition, g.BuildEpoch, rows, 24)
			}
			dir, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			parent, err := dir.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = parent.Close() }()
			if err := parent.Chmod(0700); err != nil {
				t.Fatal(err)
			}
			for name, data := range map[string]string{
				"reordered":           alter(slices.Reverse[[]MaxMindCountryNetwork]),
				"located":             alter(func(rows []MaxMindCountryNetwork) { rows[0].Country = "DE" }),
				"unlocated":           alter(func(rows []MaxMindCountryNetwork) { rows[2].Country = "FR" }),
				"registered":          alter(func(rows []MaxMindCountryNetwork) { rows[0].RegisteredCountry = "FR" }),
				"represented":         alter(func(rows []MaxMindCountryNetwork) { rows[1].RepresentedCountry = "IT" }),
				"unselected":          alter(func(rows []MaxMindCountryNetwork) { rows[7].Country = "ES" }),
				"invalid code":        alter(func(rows []MaxMindCountryNetwork) { rows[7].Country = "it" }),
				"moved IPv4":          alter(func(rows []MaxMindCountryNetwork) { rows[7].Network = netip.MustParsePrefix("1.6.0.0/16") }),
				"moved IPv6":          alter(func(rows []MaxMindCountryNetwork) { rows[0].Network = netip.MustParsePrefix("2400:5::/32") }),
				"missing network":     syntheticMMDB(edition, g.BuildEpoch, g.Networks[:7], 24),
				"cycle":               "\x00\x00\x00" + valid[3:],
				"internal alias":      valid[:3] + valid[:3] + valid[6:],
				"out of range":        "\xff\xff\xff" + valid[3:],
				"separator reference": valid[:3] + valid[3:5] + string([]byte{valid[5] + 1}) + valid[6:],
				"indirect data":       valid[:start] + "\x20\x00" + valid[start+2:],
				"truncated data":      valid[:end-1] + valid[end:],
				"unreferenced data":   valid[:end] + "\xe0" + valid[end:],
				"duplicate field":     strings.Replace(valid, "\x52registered_country", "\x47country", 1),
				"extra field":         strings.Replace(valid, "iso_code", "new_name", 1),
			} {
				t.Run(name, func(t *testing.T) {
					if data == valid {
						t.Fatal("fixture did not change the tree or data")
					}
					// Bind the exact new file and a separately validated projection.
					// Matching file metadata alone must no longer suffice.
					candidate := g
					candidate.DatabaseSHA256 = sha256.Sum256([]byte(data))
					review := syntheticMaxMindReview(t, candidate, policy)
					limit := MaxMindRetentionLimit{review.Policy.GenerationSHA256, review.ReviewedAt + 10}
					if err := dir.WriteFile(edition+".mmdb", []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
					got, err := CheckLocalMaxMindSource(parent, review, limit, func() int64 { return review.ReviewedAt })
					if name == "reordered" {
						if err != nil || got.PolicySHA256 != review.Preview.PolicySHA256 {
							t.Fatal("equivalent reordered projection was refused", err)
						}
					} else if err != errMaxMindSource || got != (MaxMindLocalSource{}) {
						t.Fatal("invalid tree or different projection exposed a result")
					}
				})
			}
		})
	}
}

func TestMaxMindCountryNodeWidths(t *testing.T) {
	for _, sample := range []struct {
		wire        []byte
		left, right int
	}{
		{[]byte{1, 2, 3, 4, 5, 6}, 0x010203, 0x040506},
		{[]byte{1, 2, 3, 0xab, 4, 5, 6}, 0xa010203, 0xb040506},
		{[]byte{0xab, 1, 2, 3, 0xcd, 4, 5, 6}, 0xab010203, 0xcd040506},
	} {
		left, right := countryNode(sample.wire)
		if left != sample.left || right != sample.right {
			t.Fatal("decoded a different node reference")
		}
	}
}
