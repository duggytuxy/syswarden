//go:build linux

package system

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"
)

func nativeRPMLoaderCacheFixture() []byte {
	strings := "libc.so.6\x00/lib64/libc.so.6\x00libpopt.so.0\x00/lib64/libpopt.so.0\x00"
	wire := make([]byte, 96+len(strings))
	copy(wire, "glibc-ld.so.cache1.1")
	put32 := func(offset int, value uint32) { binary.LittleEndian.PutUint32(wire[offset:], value) }
	put32(20, 2)
	put32(24, rpmIdentityFixtureUint32(len(strings)))
	wire[28] = 2
	copy(wire[96:], strings)
	for index, offsets := range [][2]uint32{{123, 136}, {96, 106}} {
		row := 48 + index*24
		put32(row, 0x303)
		put32(row+4, offsets[0])
		put32(row+8, offsets[1])
	}
	return wire
}

func TestNativeRPMLoaderCacheBindsUniqueNativeEntries(t *testing.T) {
	wire := nativeRPMLoaderCacheFixture()
	got, err := readNativeRPMLoaderCacheInputs(bytes.NewReader(wire), int64(len(wire)), []string{"libpopt.so.0", "libc.so.6"})
	want := []nativeRPMLoaderCacheInput{{"libpopt.so.0", "/lib64/libpopt.so.0"}, {"libc.so.6", "/lib64/libc.so.6"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("exact native cache decisions were not preserved", got, err)
	}
}

func TestNativeRPMLoaderCacheRefusesUnresolvedSelection(t *testing.T) {
	for _, change := range []string{"wrong-endianness", "entry-bound", "string-bound", "missing", "duplicate", "architecture-flags", "hardware-capability", "alternate-path", "extension-hwcap", "extension-range"} {
		t.Run(change, func(t *testing.T) {
			wire := nativeRPMLoaderCacheFixture()
			put32 := func(offset int, value uint32) { binary.LittleEndian.PutUint32(wire[offset:], value) }
			needed := []string{"libpopt.so.0"}
			switch change {
			case "wrong-endianness":
				wire[28] = 3
			case "entry-bound":
				put32(20, 4097)
			case "string-bound":
				put32(52, 1)
			case "missing":
				needed = []string{"libmissing.so.1"}
			case "duplicate":
				put32(76, 123)
				put32(80, 136)
			case "architecture-flags":
				put32(48, 3)
			case "hardware-capability":
				binary.LittleEndian.PutUint64(wire[64:], 1)
			case "alternate-path":
				wire[137] = 'x'
			case "extension-hwcap":
				offset := len(wire)
				wire = append(wire, make([]byte, 24)...)
				put32(32, rpmIdentityFixtureUint32(offset))
				put32(offset, 0xeaa42174)
				put32(offset+4, 1)
				put32(offset+8, 1)
				put32(offset+16, rpmIdentityFixtureUint32(len(wire)))
			case "extension-range":
				put32(32, rpmIdentityFixtureUint32(len(wire)+1))
			}
			if got, err := readNativeRPMLoaderCacheInputs(bytes.NewReader(wire), int64(len(wire)), needed); err == nil || got != nil {
				t.Fatal("unresolved native cache selection was admitted", got, err)
			}
		})
	}
}

func nativeRPMLoaderOrderedCacheFixture(names []string) []byte {
	wire := make([]byte, 48+24*len(names))
	copy(wire, "glibc-ld.so.cache1.1")
	put32 := func(offset int, value uint32) { binary.LittleEndian.PutUint32(wire[offset:], value) }
	put32(20, rpmIdentityFixtureUint32(len(names)))
	wire[28] = 2
	start := len(wire)
	for index, name := range names {
		row := 48 + 24*index
		put32(row, 0x303)
		put32(row+4, rpmIdentityFixtureUint32(len(wire)))
		wire = append(wire, name...)
		wire = append(wire, 0)
		put32(row+8, rpmIdentityFixtureUint32(len(wire)))
		wire = append(wire, ("/lib64/" + name)...)
		wire = append(wire, 0)
	}
	put32(24, rpmIdentityFixtureUint32(len(wire)-start))
	return wire
}

func TestNativeRPMLoaderCacheRequiresNativeOrder(t *testing.T) {
	for _, test := range []struct {
		name   string
		keys   []string
		needed []string
		accept bool
	}{
		{"numeric-descending", []string{"lib.so.10", "lib.so.9"}, []string{"lib.so.9"}, true},
		{"numeric-ascending", []string{"lib.so.9", "lib.so.10"}, []string{"lib.so.10"}, false},
		{"byte-ascending", []string{"libc.so.6", "libpopt.so.0"}, []string{"libpopt.so.0"}, false},
		{"numeric-equivalent", []string{"lib.so.01", "lib.so.1"}, []string{"lib.so.1"}, false},
		{"unrelated-equivalent", []string{"libz.so.01", "libz.so.1", "libc.so.6"}, []string{"libc.so.6"}, false},
		{"unrelated-overflow", []string{"libz.so.1", "liba.so.2147483648"}, []string{"libz.so.1"}, false},
		{"requested-overflow", []string{"lib.so.1"}, []string{"lib.so.2147483648"}, false},
		{"numeric-before-letter", []string{"lib.so.1", "lib.so.z"}, []string{"lib.so.z"}, true},
		{"maximum-signed-number", []string{"lib.so.2147483647", "lib.so.2"}, []string{"lib.so.2147483647"}, true},
		{"requested-equivalent", []string{"lib.so.1"}, []string{"lib.so.1", "lib.so.01"}, false},
		{"unsupported-key-byte", []string{"lib@.so.1"}, []string{"libc.so.6"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			wire := nativeRPMLoaderOrderedCacheFixture(test.keys)
			got, err := readNativeRPMLoaderCacheInputs(bytes.NewReader(wire), int64(len(wire)), test.needed)
			if (err == nil) != test.accept || (got != nil) != test.accept {
				t.Fatal("cache native ordering or equivalence contract changed", got, err)
			}
			if test.accept {
				want := []nativeRPMLoaderCacheInput{{test.needed[0], "/lib64/" + test.needed[0]}}
				if !reflect.DeepEqual(got, want) {
					t.Fatal("native ordered selection changed", got)
				}
			}
		})
	}
}
