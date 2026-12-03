//go:build linux

package system

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"path/filepath"
	"strings"
)

type nativeRPMLoaderCacheInput struct {
	Needed string `json:"needed"`
	Path   string `json:"path"`
}

type nativeRPMLoaderCacheKeyPart struct {
	number bool
	value  uint32
}

// glibc 2.39 _dl_cache_libcmp compares consecutive digits numerically and
// ranks a digit above a nondigit. Keep every numeric run inside signed int32
// so the native accumulation and subtraction cannot overflow. Equivalent
// spellings such as .01 and .1 remain equal, rather than byte-distinct keys.
func nativeRPMLoaderCacheKey(name string) ([]nativeRPMLoaderCacheKeyPart, bool) {
	if name == "" || name == "." || name == ".." || len(name) > 255 {
		return nil, false
	}
	parts := make([]nativeRPMLoaderCacheKeyPart, 0, len(name))
	for index := 0; index < len(name); {
		character := name[index]
		if character >= '0' && character <= '9' {
			var value uint32
			for index < len(name) && name[index] >= '0' && name[index] <= '9' {
				digit := uint32(name[index] - '0')
				if value > (2147483647-digit)/10 {
					return nil, false
				}
				value = value*10 + digit
				index++
			}
			parts = append(parts, nativeRPMLoaderCacheKeyPart{true, value})
			continue
		}
		if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character == '.' || character == '_' || character == '+' || character == '-') {
			return nil, false
		}
		parts = append(parts, nativeRPMLoaderCacheKeyPart{false, uint32(character)})
		index++
	}
	return parts, true
}

func compareNativeRPMLoaderCacheKeys(left, right []nativeRPMLoaderCacheKeyPart) int {
	for index := 0; index < len(left) && index < len(right); index++ {
		a, b := left[index], right[index]
		if a.number != b.number {
			if a.number {
				return 1
			}
			return -1
		}
		if a.value < b.value {
			return -1
		}
		if a.value > b.value {
			return 1
		}
	}
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return 0
}

// The bounded first profile admits the observed native x86_64 cache format,
// one unambiguous ordinary entry per dependency, and no hardware capability
// extension. A cache decision is not an opened file or effective resolution.
func readNativeRPMLoaderCacheInputs(reader io.ReaderAt, size int64, needed []string) ([]nativeRPMLoaderCacheInput, error) {
	refuse := func() ([]nativeRPMLoaderCacheInput, error) {
		return nil, errors.New("RPM loader cache is malformed or outside its admitted profile")
	}
	if reader == nil || size < 48 || size > 1<<20 || len(needed) == 0 || len(needed) > 128 {
		return refuse()
	}
	wire := make([]byte, int(size))
	count, err := reader.ReadAt(wire, 0)
	if err != nil {
		return nil, err
	}
	if count != len(wire) {
		return nil, io.ErrUnexpectedEOF
	}
	order := binary.LittleEndian
	if string(wire[:20]) != "glibc-ld.so.cache1.1" || wire[28] != 2 || !bytes.Equal(wire[29:32], make([]byte, 3)) || !bytes.Equal(wire[36:48], make([]byte, 12)) {
		return refuse()
	}
	entries, stringBytes := uint64(order.Uint32(wire[20:24])), uint64(order.Uint32(wire[24:28]))
	start := 48 + entries*24
	if entries == 0 || entries > 4096 || start > uint64(len(wire)) || stringBytes == 0 || stringBytes > uint64(len(wire))-start {
		return refuse()
	}
	stringEnd := start + stringBytes
	text := func(offset uint64) (string, bool) {
		if offset < start || offset >= stringEnd {
			return "", false
		}
		end := bytes.IndexByte(wire[offset:stringEnd], 0)
		if end < 1 || end > 4096 {
			return "", false
		}
		return string(wire[offset : offset+uint64(end)]), true
	}
	extension := uint64(order.Uint32(wire[32:36]))
	if extension != 0 {
		if extension < stringEnd || extension > uint64(len(wire)) || uint64(len(wire))-extension < 8 || order.Uint32(wire[extension:extension+4]) != 0xeaa42174 {
			return refuse()
		}
		sections := uint64(order.Uint32(wire[extension+4 : extension+8]))
		if sections > 16 || sections*16 > uint64(len(wire))-extension-8 {
			return refuse()
		}
		// Tag 0 describes the cache generator and cannot choose a library.
		// Tag 1 and unknown extensions require a distinct reviewed profile.
		for index := uint64(0); index < sections; index++ {
			row := wire[extension+8+index*16 : extension+24+index*16]
			offset, length := uint64(order.Uint32(row[8:12])), uint64(order.Uint32(row[12:16]))
			if order.Uint32(row[:4]) != 0 || order.Uint32(row[4:8]) != 0 || offset < extension+8+sections*16 || offset > uint64(len(wire)) || length > uint64(len(wire))-offset {
				return refuse()
			}
		}
	}
	wanted := map[string]bool{}
	var requestedKeys [][]nativeRPMLoaderCacheKeyPart
	for _, name := range needed {
		key, valid := nativeRPMLoaderCacheKey(name)
		if !valid || filepath.Base(name) != name || strings.ContainsRune(name, 0) || wanted[name] {
			return refuse()
		}
		for _, previous := range requestedKeys {
			if compareNativeRPMLoaderCacheKeys(previous, key) == 0 {
				return refuse()
			}
		}
		requestedKeys = append(requestedKeys, key)
		wanted[name] = true
	}
	selected := map[string]string{}
	var previousKey []nativeRPMLoaderCacheKeyPart
	for index := uint64(0); index < entries; index++ {
		row := wire[48+index*24 : 72+index*24]
		name, nameOK := text(uint64(order.Uint32(row[4:8])))
		path, pathOK := text(uint64(order.Uint32(row[8:12])))
		if !nameOK || !pathOK {
			return refuse()
		}
		key, valid := nativeRPMLoaderCacheKey(name)
		// Native lookup uses binary search over descending _dl_cache_libcmp
		// order. This narrow profile refuses every equivalent-key group,
		// including unrelated entries, rather than guessing its preference.
		if !valid || index > 0 && compareNativeRPMLoaderCacheKeys(previousKey, key) <= 0 {
			return refuse()
		}
		previousKey = key
		if !wanted[name] {
			continue
		}
		if selected[name] != "" || order.Uint32(row[:4]) != 0x303 || order.Uint32(row[12:16]) != 0 || order.Uint64(row[16:24]) != 0 || filepath.Clean(path) != path || path != "/lib64/"+name {
			return refuse()
		}
		selected[name] = path
	}
	result := make([]nativeRPMLoaderCacheInput, 0, len(needed))
	for _, name := range needed {
		if selected[name] == "" {
			return refuse()
		}
		result = append(result, nativeRPMLoaderCacheInput{name, selected[name]})
	}
	return result, nil
}
