package geoip

import (
	"bytes"
	"crypto/sha256"
	"io"
	"unicode/utf8"
)

// Decode only the direct metadata fields needed by country review.
// Reject pointers, extensions and unrecognized structures before reading
// the search tree. A matching trailer cannot authenticate network records.
const countryMetadataMarker = "\xab\xcd\xefMaxMind.com"

type countryMetadata []byte

// The supported metadata profile has small maps and arrays. Strings can
// use the one- or two-byte extended length forms. No recursive traversal.
func (m *countryMetadata) size(kind byte) (int, bool) {
	if len(*m) == 0 {
		return 0, false
	}
	control := (*m)[0]
	*m = (*m)[1:]
	actual, n := control>>5, int(control&31)
	if actual == 0 {
		if len(*m) == 0 || ((*m)[0] != 2 && (*m)[0] != 4) {
			return 0, false
		}
		actual = (*m)[0] + 7
		*m = (*m)[1:]
	}
	if actual != kind {
		return 0, false
	}
	switch n {
	case 29:
		if len(*m) < 1 {
			return 0, false
		}
		n = 29 + int((*m)[0])
		*m = (*m)[1:]
	case 30:
		if len(*m) < 2 {
			return 0, false
		}
		n = 285 + int((*m)[0])*256 + int((*m)[1])
		*m = (*m)[2:]
	case 31:
		return 0, false
	}
	return n, n <= len(*m)
}

func (m *countryMetadata) text() (string, bool) {
	n, ok := m.size(2)
	if !ok || n == 0 || !utf8.Valid((*m)[:n]) || bytes.IndexByte((*m)[:n], 0) >= 0 {
		return "", false
	}
	s := string((*m)[:n])
	*m = (*m)[n:]
	return s, true
}

func (m *countryMetadata) number(kind byte, width int) (int64, bool) {
	n, ok := m.size(kind)
	// Build times must fit the signed Unix seconds used by review.
	if !ok || n > width || (n == 8 && (*m)[0] >= 128) {
		return 0, false
	}
	var value int64
	for _, b := range (*m)[:n] {
		value = value<<8 | int64(b)
	}
	*m = (*m)[n:]
	return value, true
}

func (m *countryMetadata) labels(description bool) bool {
	kind := byte(11)
	if description {
		kind = 7
	}
	n, ok := m.size(kind)
	if !ok || n > 64 {
		return false
	}
	seen := make(map[string]bool)
	for range n {
		language, ok := m.text()
		if !ok || seen[language] {
			return false
		}
		seen[language] = true
		if description {
			if _, ok := m.text(); !ok {
				return false
			}
		}
	}
	return true
}

// Require the nine standard metadata fields exactly once, in any order.
// Restrict review to format 2.0 and a dual-stack tree.
func (m countryMetadata) treeLayout(review MaxMindCountryPreview) (int, int, bool) {
	n, ok := m.size(7)
	if !ok || n != 9 {
		return 0, 0, false
	}
	seen := make(map[string]bool)
	var nodes, bits int64
	for range n {
		key, ok := m.text()
		if !ok || seen[key] {
			return 0, 0, false
		}
		seen[key] = true
		switch key {
		case "database_type":
			edition, valid := m.text()
			ok = valid && edition == review.Edition
		case "build_epoch":
			epoch, valid := m.number(9, 8)
			ok = valid && epoch == review.BuildEpoch
		case "node_count":
			nodes, ok = m.number(6, 4)
		case "record_size":
			bits, ok = m.number(5, 2)
		case "ip_version", "binary_format_major_version", "binary_format_minor_version":
			value, valid := m.number(5, 2)
			ok = valid && (key == "ip_version" && value == 6 ||
				key == "binary_format_major_version" && value == 2 ||
				key == "binary_format_minor_version" && value == 0)
		case "languages", "description":
			ok = m.labels(key == "description")
		default:
			return 0, 0, false
		}
		if !ok {
			return 0, 0, false
		}
	}
	if len(m) != 0 || nodes == 0 || (bits != 24 && bits != 28 && bits != 32) {
		return 0, 0, false
	}
	// A node contains two records. Bound the multiplication by the
	// same source limit used for the whole database.
	width := bits / 4
	if nodes > maxMindSourceBytes/width {
		return 0, 0, false
	}
	return int(nodes), int(width), true
}

func matchesCountryDatabase(file io.ReaderAt, size int64, review MaxMindCountryPreview) bool {
	if size <= 0 || size > maxMindSourceBytes {
		return false
	}
	const limit = 128 << 10
	start := max(0, size-limit)
	tail := make([]byte, size-start)
	if n, err := file.ReadAt(tail, start); err != nil || n != len(tail) {
		return false
	}
	marker := bytes.LastIndex(tail, []byte(countryMetadataMarker))
	if marker < 0 {
		return false
	}
	m := countryMetadata(tail[marker+len(countryMetadataMarker):])
	nodes, width, ok := m.treeLayout(review)
	tree := int64(nodes * width)
	var separator [16]byte
	if !ok || tree+int64(len(separator)) >= start+int64(marker) {
		return false
	}
	n, err := file.ReadAt(separator[:], tree)
	if err != nil || n != len(separator) || separator != [16]byte{} {
		return false
	}
	body := make([]byte, start+int64(marker))
	if n, err := file.ReadAt(body, 0); err != nil || n != len(body) || !bytes.Equal(body[tree:tree+16], separator[:]) {
		return false
	}
	// Hash the exact bytes used for traversal and metadata decoding.
	hash := sha256.New()
	_, _ = hash.Write(body)
	_, _ = hash.Write(tail[marker:])
	if [sha256.Size]byte(hash.Sum(nil)) != review.DatabaseSHA256 {
		return false
	}
	return matchCountryTree(body[:tree], width, body[tree+16:], review)
}
