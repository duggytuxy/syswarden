package geoip

import (
	"crypto/sha256"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

// One synthetic node, zero separator and a dummy data byte. Only the
// metadata is decoded. These bytes cannot establish any country record.
func syntheticCountryFile(edition string, epoch int64) string {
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
	return strings.Repeat("\x00", 6+16) + "\xe0\xab\xcd\xefMaxMind.com\xe9" +
		text("node_count") + "\xc1\x01" +
		text("record_size") + "\xa1\x18" +
		text("ip_version") + "\xa1\x06" +
		text("database_type") + text(edition) +
		text("languages") + "\x01\x04" + text("en") +
		text("binary_format_major_version") + "\xa1\x02" +
		text("binary_format_minor_version") + "\xa0" +
		text("build_epoch") + "\x08\x02" + string(build[:]) +
		text("description") + "\xe1" + text("en") + text("synthetic")
}

func TestMaxMindCountryChecksPinnedFileMetadata(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			g, policy := syntheticMaxMind(t, edition)
			valid := syntheticCountryFile(edition, g.BuildEpoch)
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
			change := func(from, to string) string {
				t.Helper()
				if !strings.Contains(valid, from) {
					t.Fatal("missing fixture field")
				}
				return strings.Replace(valid, from, to, 1)
			}
			for name, data := range map[string]string{
				"valid":                 valid,
				"valid 28":              "\x00" + change("record_size\xa1\x18", "record_size\xa1\x1c"),
				"valid 32":              "\x00\x00" + change("record_size\xa1\x18", "record_size\xa1\x20"),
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
				"wrong field type":      change("node_count\xc1", "node_count\xa1"),
				"empty tree":            change("node_count\xc1\x01", "node_count\xc0"),
				"oversize tree":         change("node_count\xc1\x01", "node_count\xc4\xff\xff\xff\xff"),
				"wrong width":           change("record_size\xa1\x18", "record_size\xa1\x19"),
				"separator":             valid[:6] + "\x01" + valid[7:],
				"no data":               valid[:22] + valid[23:],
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
				if matchesCountryMetadata(strings.NewReader(valid), int64(i), review.Preview) {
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
	for _, offset := range []int64{0, 6} {
		reader := shortCountryRead{strings.NewReader(valid), offset}
		if matchesCountryMetadata(reader, int64(len(valid)), review.Preview) {
			t.Fatal("inconsistent read yielded metadata")
		}
	}
}
