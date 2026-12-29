package geoip

import (
	"crypto/sha256"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func syntheticCountryDirectory(t *testing.T) (*os.Root, *os.File) {
	t.Helper()
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	parent, err := dir.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = parent.Close() })
	if err := parent.Chmod(0700); err != nil { // #nosec G302 -- [0700] Create a private writable and traversable directory for synthetic country trees.
		t.Fatal(err)
	}
	return dir, parent
}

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
			dir, parent := syntheticCountryDirectory(t)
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

func TestMaxMindCountryTreeChecksIPv4Aliases(t *testing.T) {
	mapped := syntheticCountryAlias{"::ffff:0:0/96", 96}
	teredo := syntheticCountryAlias{"2001::/32", 96}
	sixToFour := syntheticCountryAlias{"2002::/16", 96}
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		g, policy := syntheticMaxMind(t, edition)
		dir, parent := syntheticCountryDirectory(t)
		for _, bits := range []byte{24, 28, 32} {
			for _, tc := range []struct {
				name    string
				aliases []syntheticCountryAlias
				valid   bool
			}{
				{"mapped", []syntheticCountryAlias{mapped}, true},
				{"combined", []syntheticCountryAlias{mapped, teredo, sixToFour}, true},
				{"different subtree", []syntheticCountryAlias{mapped, {"2001::/32", 97}}, false},
				{"parent", []syntheticCountryAlias{{"2002::/16", 95}}, false},
				{"shifted", []syntheticCountryAlias{{"2002::/17", 96}}, false},
				{"different prefix", []syntheticCountryAlias{{"::fffe:0:0/96", 96}}, false},
				{"ordinary IPv6", []syntheticCountryAlias{{"2401::/16", 96}}, false},
				{"changed IPv4", []syntheticCountryAlias{mapped, teredo, sixToFour}, false},
			} {
				t.Run(edition+"/"+strconv.Itoa(int(bits))+"/"+tc.name, func(t *testing.T) {
					rows := slices.Clone(g.Networks)
					if tc.name == "changed IPv4" {
						rows[7].Country = "FR"
					}
					raw := syntheticMMDB(edition, g.BuildEpoch, rows, bits, tc.aliases...)
					candidate := g
					candidate.DatabaseSHA256 = sha256.Sum256([]byte(raw))
					review := syntheticMaxMindReview(t, candidate, policy)
					limit := MaxMindRetentionLimit{review.Policy.GenerationSHA256, review.ReviewedAt + 10}
					if err := dir.WriteFile(edition+".mmdb", []byte(raw), 0600); err != nil {
						t.Fatal(err)
					}
					got, err := CheckLocalMaxMindSource(parent, review, limit, func() int64 { return review.ReviewedAt })
					if tc.valid {
						if err != nil || got.PolicySHA256 != review.Preview.PolicySHA256 || got.DatabaseSHA256 != candidate.DatabaseSHA256 {
							t.Fatal("IPv4 alias changed the reviewed policy", err)
						}
					} else if err != errMaxMindSource || got != (MaxMindLocalSource{}) {
						t.Fatal("unrecognized alias or changed IPv4 network returned a result")
					}
				})
			}
		}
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
