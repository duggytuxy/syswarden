package geoip

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func syntheticCountryFile(edition string, epoch int64) string {
	return syntheticMMDB(edition, epoch, syntheticCountryRows(epoch), 24)
}

type syntheticCountryAlias struct {
	prefix      string
	targetDepth int
}

// Construct the search tree from disjoint synthetic prefixes. Unused
// edges are zero, data offsets are negative until the node count is known.
func syntheticMMDB(edition string, epoch int64, rows []MaxMindCountryNetwork, bits byte, aliases ...syntheticCountryAlias) string {
	text := func(s string) string {
		size := len(s)
		if size > 28 {
			panic("invalid synthetic metadata string")
		}
		return string([]byte{0x40 + byte(size)}) + s
	}
	var build [8]byte
	if epoch <= 0 {
		panic("invalid synthetic metadata time")
	}
	binary.BigEndian.PutUint64(build[:], uint64(epoch))
	nodes := make([][2]int, 1)
	var data, tree []byte
	insert := func(address [16]byte, depth, ref int) {
		index := 0
		for i := range depth {
			side := (address[i/8] >> (7 - i%8)) & 1
			if i == depth-1 {
				nodes[index][side] = ref
				break
			}
			if nodes[index][side] == 0 {
				nodes[index][side] = len(nodes)
				nodes = append(nodes, [2]int{})
			}
			index = nodes[index][side]
		}
	}
	for _, row := range rows {
		address, depth := row.Network.Addr().As16(), row.Network.Bits()
		if row.Network.Addr().Is4() {
			address[10], address[11] = 0, 0
			depth += 96
		}
		insert(address, depth, -1-len(data))
		first := len(data)
		data = append(data, 0xe0)
		fields := []string{"country", "registered_country", "represented_country"}
		for i, code := range []string{row.Country, row.RegisteredCountry, row.RepresentedCountry} {
			if code != "" {
				data[first]++
				data = append(data, text(fields[i])+"\xe1"+text("iso_code")+text(code)...)
			}
		}
	}
	for _, alias := range aliases {
		prefix := netip.MustParsePrefix(alias.prefix)
		ref := 0
		for range alias.targetDepth {
			ref = nodes[ref][0]
			if ref <= 0 {
				panic("missing synthetic alias target")
			}
		}
		insert(prefix.Addr().As16(), prefix.Bits(), ref)
	}
	for _, node := range nodes {
		var pair [2][4]byte
		for i, ref := range node {
			if ref == 0 {
				ref = len(nodes)
			} else if ref < 0 {
				ref = len(nodes) + 15 - ref
			}
			if ref < 0 || ref > 0xffffff {
				panic("unrepresentable synthetic reference")
			}
			binary.BigEndian.PutUint32(pair[i][:], uint32(ref))
		}
		if bits == 32 {
			tree = append(tree, pair[0][:]...)
			tree = append(tree, pair[1][:]...)
		} else {
			tree = append(tree, pair[0][1:]...)
			if bits == 28 {
				tree = append(tree, 0)
			}
			tree = append(tree, pair[1][1:]...)
		}
	}
	return string(tree) + strings.Repeat("\x00", 16) + string(data) + "\xab\xcd\xefMaxMind.com\xe9" +
		text("node_count") + "\xc4" + syntheticNodeCount(len(nodes)) +
		text("record_size") + "\xa1" + string([]byte{bits}) +
		text("ip_version") + "\xa1\x06" +
		text("database_type") + text(edition) +
		text("languages") + "\x01\x04" + text("en") +
		text("binary_format_major_version") + "\xa1\x02" +
		text("binary_format_minor_version") + "\xa0" +
		text("build_epoch") + "\x08\x02" + string(build[:]) +
		text("description") + "\xe1" + text("en") + text("synthetic")
}

func syntheticNodeCount(n int) string {
	if n < 1 || n > 0xffffff {
		panic("unrepresentable synthetic node count")
	}
	return string(binary.BigEndian.AppendUint32(nil, uint32(n)))
}

func syntheticTreeSize(raw string) int {
	index := strings.LastIndex(raw, "node_count\xc4") + len("node_count\xc4")
	return int(binary.BigEndian.Uint32([]byte(raw[index:index+4]))) * 6
}

func TestMaxMindCountryChecksPinnedFileMetadata(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			g, policy := syntheticMaxMind(t, edition)
			valid := syntheticCountryFile(edition, g.BuildEpoch)
			tree := syntheticTreeSize(valid)
			count := "node_count\xc4" + syntheticNodeCount(tree/6)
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
			if err := parent.Chmod(0700); err != nil { // #nosec G302 -- [0700] Set up a private, traversable parent for pinned MaxMind file metadata checks.
				t.Fatal(err)
			}
			change := func(from, to string) string {
				t.Helper()
				if !strings.Contains(valid, from) {
					t.Fatal("missing fixture field")
				}
				return strings.Replace(valid, from, to, 1)
			}
			for name, data := range map[string]string{
				"valid":                 valid,
				"valid 28":              syntheticMMDB(edition, g.BuildEpoch, g.Networks, 28),
				"valid 32":              syntheticMMDB(edition, g.BuildEpoch, g.Networks, 32),
				"valid extended string": change("\x49synthetic", "\x5d\x00"+strings.Repeat("x", 29)),
				"valid long string":     change("\x49synthetic", "\x5e\x00\x00"+strings.Repeat("x", 285)),
				"out of range epoch":    change("build_epoch\x08\x02\x00", "build_epoch\x08\x02\x80"),
				"unknown extension":     change("MaxMind.com\xe9", "MaxMind.com\x09\x00"),
				"wrong edition":         syntheticCountryFile("Other-Country", g.BuildEpoch),
				"changed epoch":         syntheticCountryFile(edition, g.BuildEpoch+1),
				"missing marker":        change("MaxMind.com", "Other"),
				"truncated":             valid[:len(valid)-1],
				"extra bytes":           valid + "x",
				"duplicate":             change("ip_version", "node_count"),
				"wrong field type":      change("node_count\xc4", "node_count\xa4"),
				"empty tree":            change(count, "node_count\xc0"),
				"oversize tree":         change(count, "node_count\xc4\xff\xff\xff\xff"),
				"wrong width":           change("record_size\xa1\x18", "record_size\xa1\x19"),
				"separator":             valid[:tree] + "\x01" + valid[tree+1:],
				"no data":               valid[:tree+16] + valid[strings.LastIndex(valid, countryMetadataMarker):],
				"ipv4 only":             change("ip_version\xa1\x06", "ip_version\xa1\x04"),
				"format":                change("major_version\xa1\x02", "major_version\xa1\x03"),
				"pointer":               change("languages\x01\x04", "languages\x20\x00"),
				"invalid text":          change("synthetic", "syntheti\xff"),
				"oversize metadata":     valid + strings.Repeat("x", 128<<10),
			} {
				t.Run(name, func(t *testing.T) {
					// Even the invalid fixtures have an exactly matching digest.
					candidate := g
					candidate.DatabaseSHA256 = sha256.Sum256([]byte(data))
					review := syntheticMaxMindReview(t, candidate, policy)
					limit := MaxMindRetentionLimit{review.Policy.GenerationSHA256, review.ReviewedAt + 10}
					if err := dir.WriteFile(edition+".mmdb", []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
					got, err := CheckLocalMaxMindSource(parent, review, limit, func() int64 { return review.ReviewedAt })
					if strings.HasPrefix(name, "valid") {
						if err != nil || got.DatabaseSHA256 != candidate.DatabaseSHA256 {
							t.Fatal("valid metadata refused", err)
						}
					} else if err != errMaxMindSource || got != (MaxMindLocalSource{}) {
						t.Fatal("invalid metadata returned a source or specific diagnostic")
					}
				})
			}
			review := syntheticMaxMindReview(t, g, policy)
			for i := range len(valid) {
				if matchesCountryDatabase(strings.NewReader(valid), int64(i), review.Preview) {
					t.Fatal("truncated metadata accepted")
				}
			}
		})
	}
}

// Model an inconsistent ReaderAt reporting success for a short read.
// The separator cannot be accepted just because its buffer starts zeroed.
type shortCountryRead struct {
	reader *strings.Reader
	offset int64
}

func (r shortCountryRead) ReadAt(buf []byte, offset int64) (int, error) {
	n, err := r.reader.ReadAt(buf, offset)
	if offset == r.offset && n > 0 && err == nil {
		return n - 1, nil
	}
	return n, err
}

func TestMaxMindCountryMetadataRejectsShortReads(t *testing.T) {
	g, policy := syntheticMaxMind(t, "GeoLite2-Country")
	review := syntheticMaxMindReview(t, g, policy)
	valid := syntheticCountryFile(g.DatabaseType, g.BuildEpoch)
	for _, offset := range []int64{0, int64(syntheticTreeSize(valid))} {
		reader := shortCountryRead{strings.NewReader(valid), offset}
		if matchesCountryDatabase(reader, int64(len(valid)), review.Preview) {
			t.Fatal("inconsistent read yielded metadata")
		}
	}
}
