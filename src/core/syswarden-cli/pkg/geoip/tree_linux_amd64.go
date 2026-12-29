package geoip

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
)

// A node stores two big-endian references. In a 28-bit tree each
// reference contributes its high nibble to the shared middle byte.
func countryNode(node []byte) (int, int) {
	switch len(node) {
	case 6:
		return int(binary.BigEndian.Uint32(node[:4]) >> 8), int(binary.BigEndian.Uint32(node[2:]) & 0xffffff)
	case 7:
		left := binary.BigEndian.Uint32(node[:4]) >> 8
		return int(left | uint32(node[3]>>4)<<24), int(binary.BigEndian.Uint32(node[3:]) & 0xfffffff)
	default:
		return int(binary.BigEndian.Uint32(node)), int(binary.BigEndian.Uint32(node[4:]))
	}
}

// Direct maps only. Do not follow data pointers or skip unknown fields.
// Bound the work even when many leaves refer to a single data record.
func decodeCountryRecord(data []byte) (MaxMindCountryNetwork, int) {
	var row MaxMindCountryNetwork
	m := countryMetadata(data[:min(len(data), 128)])
	start := len(m)
	n, ok := m.size(7)
	if !ok || n > 3 {
		return row, 0
	}
	for range n {
		key, ok := m.text()
		if !ok {
			return row, 0
		}
		var field *string
		switch key {
		case "country":
			field = &row.Country
		case "registered_country":
			field = &row.RegisteredCountry
		case "represented_country":
			field = &row.RepresentedCountry
		default:
			return row, 0
		}
		if count, ok := m.size(7); !ok || count != 1 || *field != "" {
			return row, 0
		}
		if name, ok := m.text(); !ok || name != "iso_code" {
			return row, 0
		}
		code, ok := m.text()
		if !ok || len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
			return row, 0
		}
		*field = code
	}
	return row, start - len(m)
}

// Only these exact special-use prefixes can reference the already
// traversed IPv4 root. Never expand them into an IPv6 policy.
func countryIPv4Alias(depth int, address [16]byte) bool {
	switch depth {
	case 96:
		return address == [16]byte{10: 0xff, 11: 0xff} // ::ffff:0:0/96
	case 32:
		return address == [16]byte{0x20, 0x01} // 2001::/32
	case 16:
		return address == [16]byte{0x20, 0x02} // 2002::/16
	}
	return false
}

// Walk left before right, with IPv4 below 96 zero bits. This is the
// projection's address order. A valid projection already binds public
// ranges, country codes and both families.
func matchCountryTree(tree []byte, width int, data []byte, review MaxMindCountryPreview) bool {
	if width < 6 || width > 8 || len(tree) == 0 || len(tree)%width != 0 || len(data) == 0 {
		return false
	}
	nodes := len(tree) / width
	seen := make([]bool, nodes)
	used := make([]byte, (len(data)+7)/8)
	h := countryGenerationHash(review.Edition, review.BuildEpoch, review.DatabaseSHA256)
	var visited, records, ipv4, ipv6 int
	ipv4Root := -1
	var walk func(int, int, [16]byte) bool
	walk = func(ref, depth int, address [16]byte) bool {
		switch {
		case ref == nodes:
			return true
		case ref < nodes:
			if seen[ref] {
				return ref == ipv4Root && countryIPv4Alias(depth, address)
			}
			if depth >= 128 {
				return false
			}
			if depth == 96 && address == [16]byte{} {
				ipv4Root = ref
			}
			seen[ref] = true
			visited++
			left, right := countryNode(tree[ref*width : (ref+1)*width])
			if !walk(left, depth+1, address) {
				return false
			}
			address[depth/8] |= 0x80 >> (depth % 8)
			return walk(right, depth+1, address)
		}
		offset := ref - nodes - 16
		if offset < 0 || offset >= len(data) {
			return false
		}
		row, n := decodeCountryRecord(data[offset:])
		if n == 0 {
			return false
		}
		mask := byte(1 << (offset % 8))
		if used[offset/8]&mask == 0 {
			used[offset/8] |= mask
			records++
		}
		if depth > 96 && [12]byte(address[:12]) == [12]byte{} {
			row.Network = netip.PrefixFrom(netip.AddrFrom4([4]byte(address[12:])), depth-96)
			ipv4++
		} else {
			if depth < 3 || address[0]&0xe0 != 0x20 {
				return false
			}
			row.Network = netip.PrefixFrom(netip.AddrFrom16(address), depth)
			ipv6++
		}
		if ipv4 > maximumSnapshotPrefixesPerFamily || ipv6 > maximumSnapshotPrefixesPerFamily {
			return false
		}
		row.writeDigest(h)
		return true
	}
	if !walk(0, 0, [16]byte{}) || visited != nodes || [sha256.Size]byte(h.Sum(nil)) != review.GenerationSHA256 {
		return false
	}
	// Every byte must belong to a referenced record, and no leaf may
	// point into the middle of another record. Allow reused records.
	for offset := 0; offset < len(data); {
		if used[offset/8]&(1<<(offset%8)) == 0 {
			return false
		}
		_, n := decodeCountryRecord(data[offset:])
		if n == 0 {
			return false
		}
		records--
		offset += n
	}
	return records == 0
}
