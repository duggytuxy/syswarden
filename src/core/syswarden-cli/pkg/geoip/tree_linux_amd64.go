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

// During the final sequential pass, direct marks every direct field
// boundary. A backward pointer must refer to one of these exact offsets.
// The earlier tree walk visits records in address order, not file order.
type countryRecords struct {
	data   []byte
	direct []byte
}

// Resolve at most one MMDB data pointer. Offsets start after the zero
// separator. Two- and three-byte encodings omit the lower offset ranges.
func (r countryRecords) resolve(cursor *int) (offset int, indirect bool, ok bool) {
	start := *cursor
	if start < 0 || start >= len(r.data) {
		return 0, false, false
	}
	control := r.data[start]
	if control>>5 != 1 {
		if r.direct != nil {
			r.direct[start/8] |= 1 << (start % 8)
		}
		return start, false, true
	}
	width := 1 + int(control>>3&3)
	offset = int(control & 7)
	end := start + width + 1
	if end > len(r.data) || (width == 4 && offset != 0) {
		return 0, false, false
	}
	for _, b := range r.data[start+1 : end] {
		offset = offset<<8 | int(b)
	}
	switch width {
	case 2:
		offset += 2048
	case 3:
		offset += 526336
	}
	if offset >= start || r.data[offset]>>5 == 1 ||
		(r.direct != nil && r.direct[offset/8]&(1<<(offset%8)) == 0) {
		return 0, false, false
	}
	*cursor = end
	return offset, true, true
}

func (r countryRecords) text(cursor *int) (string, bool) {
	offset, indirect, ok := r.resolve(cursor)
	if !ok {
		return "", false
	}
	end := min(len(r.data), offset+128)
	m := countryMetadata(r.data[offset:end])
	value, ok := m.text()
	if !indirect {
		*cursor = end - len(m)
	}
	return value, ok
}

func (r countryRecords) location(cursor *int) (string, bool) {
	offset, indirect, ok := r.resolve(cursor)
	if !ok || r.data[offset] != 0xe1 {
		return "", false
	}
	pos := offset + 1
	if key, ok := r.text(&pos); !ok || key != "iso_code" {
		return "", false
	}
	code, ok := r.text(&pos)
	if !ok || len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return "", false
	}
	if !indirect {
		*cursor = pos
	}
	return code, true
}

// Only direct top-level maps with up to three known fields. The nested
// maps have a single known member. No recursive pointer traversal.
func (r countryRecords) decode(offset int) (MaxMindCountryNetwork, int) {
	var row MaxMindCountryNetwork
	if offset < 0 || offset >= len(r.data) || r.data[offset] < 0xe0 || r.data[offset] > 0xe3 {
		return row, 0
	}
	cursor := offset + 1
	for range r.data[offset] - 0xe0 {
		key, ok := r.text(&cursor)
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
		code, ok := r.location(&cursor)
		if !ok || *field != "" || cursor-offset > 128 {
			return row, 0
		}
		*field = code
	}
	return row, cursor - offset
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
	reader := countryRecords{data: data}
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
		row, n := reader.decode(offset)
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
	// point into the middle of another record. Recheck all pointer
	// targets against the direct fields in physical record order.
	reader.direct = make([]byte, len(used))
	for offset := 0; offset < len(data); {
		if used[offset/8]&(1<<(offset%8)) == 0 {
			return false
		}
		_, n := reader.decode(offset)
		if n == 0 {
			return false
		}
		records--
		offset += n
	}
	return records == 0
}
