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

func TestMaxMindCountryTreeBindsCompressedFields(t *testing.T) {
	const direct = "\xe1\x47country\xe1\x48iso_code\x42FR"
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		g, policy := syntheticMaxMind(t, edition)
		g.Networks[7].Country = "FR"
		dir, parent := syntheticCountryDirectory(t)
		for _, bits := range []byte{24, 28, 32} {
			raw := syntheticMMDB(edition, g.BuildEpoch, g.Networks, bits)
			end := strings.LastIndex(raw, countryMetadataMarker)
			start := end - len(direct)
			if raw[start:end] != direct {
				t.Fatal("expected a direct final country record")
			}
			// The first record has the same located country, and a
			// different registered country. The last row is IPv4.
			for _, tc := range []struct {
				name, record string
				valid        bool
			}{
				{"key and whole map", "\xe1\x20\x01\x20\x09", true},
				{"nested key and code", "\xe1\x20\x01\xe1\x20\x0a\x20\x13", true},
				{"wide pointer", "\xe1\x38\x00\x00\x00\x01\x20\x09", true},
				{"changed location", "\xe1\x20\x01\x20\x29", false},
				{"duplicate key", "\xe2\x20\x01\x20\x09\x20\x01\x20\x09", false},
				{"wrong field type", "\xe1\x20\x09\x20\x09", false},
				{"middle of string", "\xe1\x20\x02\x20\x09", false},
				{"outside data", "\xe1\x20\x01\x38\xff\xff\xff\xff", false},
				{"truncated", "\xe1\x20\x01\x38\x00\x00\x00", false},
				{"reserved bits", "\xe1\x39\x00\x00\x00\x01\x20\x09", false},
			} {
				t.Run(edition+"/"+strconv.Itoa(int(bits))+"/"+tc.name, func(t *testing.T) {
					data := raw[:start] + tc.record + raw[end:]
					candidate := g
					candidate.DatabaseSHA256 = sha256.Sum256([]byte(data))
					review := syntheticMaxMindReview(t, candidate, policy)
					limit := MaxMindRetentionLimit{review.Policy.GenerationSHA256, review.ReviewedAt + 10}
					if err := dir.WriteFile(edition+".mmdb", []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
					got, err := CheckLocalMaxMindSource(parent, review, limit, func() int64 { return review.ReviewedAt })
					if tc.valid {
						if err != nil || got.PolicySHA256 != review.Preview.PolicySHA256 || got.DatabaseSHA256 != candidate.DatabaseSHA256 {
							t.Fatal("equivalent compressed fields changed the review", err)
						}
					} else if err != errMaxMindSource || got != (MaxMindLocalSource{}) {
						t.Fatal("invalid compressed field or changed projection returned a result")
					}
				})
			}
		}
	}
}

func TestMaxMindCountryPointerWidthsAndBoundaries(t *testing.T) {
	for _, tc := range []struct {
		wire   string
		target int
	}{
		{"\x27\xff", 2047},
		{"\x28\x00\x00", 2048},
		{"\x2f\xff\xff", 526335},
		{"\x30\x00\x00\x00", 526336},
		{"\x31\x00\x00\x00", 526336 + 1<<24},
		{"\x38\x00\x08\x08\x00", 526336},
	} {
		data := append(make([]byte, tc.target), "\x42DE"...)
		at := len(data)
		data = append(data, tc.wire...)
		r := countryRecords{data: data, direct: make([]byte, (len(data)+7)/8)}
		cursor := at
		if _, ok := r.text(&cursor); ok {
			t.Fatal("accepted a pointer without a known direct field")
		}
		cursor = tc.target
		if code, ok := r.text(&cursor); !ok || code != "DE" || cursor != at {
			t.Fatal("direct field failed")
		}
		if code, ok := r.text(&cursor); !ok || code != "DE" || cursor != len(data) {
			t.Fatal("pointer did not consume its exact encoded width", tc.target)
		}
	}
	for _, sample := range []struct {
		wire   string
		offset int
	}{
		{"\x20\x00", 0},
		{"\x20\x02\x42FR", 0},
		{"\x42FR\x20\x00\x20\x03", 5},
	} {
		r := countryRecords{data: []byte(sample.wire)}
		offset := sample.offset
		if _, ok := r.text(&offset); ok {
			t.Fatal("accepted a self reference, forward pointer or chained pointer")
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
