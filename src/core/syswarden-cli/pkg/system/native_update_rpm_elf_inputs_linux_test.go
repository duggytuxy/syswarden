//go:build linux

package system

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"reflect"
	"testing"
)

// The section-header coordinates deliberately point outside the file. Only
// the loadable program segments describe this fixture's native dependencies.
func nativeRPMELFInputsFixture() []byte {
	wire := make([]byte, 4096)
	copy(wire, []byte{'\x7f', 'E', 'L', 'F', 2, 1, 1})
	put16 := func(offset int, value uint16) { binary.LittleEndian.PutUint16(wire[offset:], value) }
	put32 := func(offset int, value uint32) { binary.LittleEndian.PutUint32(wire[offset:], value) }
	put64 := func(offset int, value uint64) { binary.LittleEndian.PutUint64(wire[offset:], value) }
	put16(16, uint16(elf.ET_DYN))
	put16(18, uint16(elf.EM_X86_64))
	put32(20, 1)
	put64(32, 64)
	put64(40, 1<<40)
	put16(52, 64)
	put16(54, 56)
	put16(56, 3)
	put16(58, 64)
	put16(60, 1)
	segment := func(index int, kind uint32, offset, size uint64) {
		at := 64 + index*56
		put32(at, kind)
		put64(at+8, offset)
		put64(at+16, 0x400000+offset)
		put64(at+32, size)
		put64(at+40, size)
	}
	segment(0, uint32(elf.PT_LOAD), 0, uint64(len(wire)))
	segment(1, uint32(elf.PT_DYNAMIC), 0x200, 8*16)
	interpreter := "/lib64/ld-linux-x86-64.so.2\x00"
	segment(2, uint32(elf.PT_INTERP), 0x300, uint64(len(interpreter)))
	copy(wire[0x300:], interpreter)
	strings := "\x00libc.so.6\x00libpopt.so.0\x00libexample.so.1\x00"
	copy(wire[0x400:], strings)
	entries := [][2]uint64{
		{uint64(elf.DT_STRTAB), 0x400400},
		{uint64(elf.DT_STRSZ), uint64(len(strings))},
		{uint64(elf.DT_NEEDED), 1},
		{uint64(elf.DT_NEEDED), 11},
		{uint64(elf.DT_SONAME), 24},
		{uint64(elf.DT_FLAGS), 8},
		{uint64(elf.DT_FLAGS_1), 0x8000001},
		{0, 0},
	}
	for index, entry := range entries {
		put64(0x200+index*16, entry[0])
		put64(0x208+index*16, entry[1])
	}
	return wire
}

func TestNativeRPMELFInputsUseLoaderSegments(t *testing.T) {
	wire := nativeRPMELFInputsFixture()
	got, err := readNativeRPMELFInputs(bytes.NewReader(wire), int64(len(wire)))
	want := &nativeRPMELFInputs{Interpreter: "/lib64/ld-linux-x86-64.so.2", Needed: []string{"libc.so.6", "libpopt.so.0"}, SONAME: "libexample.so.1", Flags: 8, Flags1: 0x8000001}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("loader-facing dependency inputs were not preserved", got, err)
	}
}

func TestNativeRPMELFInputsRefuseSearchAndAuditHooks(t *testing.T) {
	for _, hook := range []struct {
		name string
		tag  uint64
	}{
		{"rpath", uint64(elf.DT_RPATH)},
		{"runpath", uint64(elf.DT_RUNPATH)},
		{"dependency-audit", 0x6ffffefb},
		{"audit", 0x6ffffefc},
		{"auxiliary", 0x7ffffffd},
		{"filter", 0x7fffffff},
	} {
		t.Run(hook.name, func(t *testing.T) {
			wire := nativeRPMELFInputsFixture()
			binary.LittleEndian.PutUint64(wire[0x250:], hook.tag)
			if got, err := readNativeRPMELFInputs(bytes.NewReader(wire), int64(len(wire))); err == nil || got != nil {
				t.Fatal("native startup hook was admitted", got, err)
			}
		})
	}
}

func TestNativeRPMELFInputsRefuseMalformedLoaderInputs(t *testing.T) {
	for _, change := range []string{"wrong-architecture", "program-count", "segment-range", "dynamic-unmapped", "dynamic-duplicate", "dynamic-unterminated", "strings-unmapped", "strings-oversized", "duplicate-string-table", "needed-path", "needed-empty", "needed-duplicate", "interpreter-changed", "overlapping-loads", "origin-flag", "nodeflib-flag"} {
		t.Run(change, func(t *testing.T) {
			wire := nativeRPMELFInputsFixture()
			put64 := func(offset int, value uint64) { binary.LittleEndian.PutUint64(wire[offset:], value) }
			switch change {
			case "wrong-architecture":
				binary.LittleEndian.PutUint16(wire[18:], uint16(elf.EM_AARCH64))
			case "program-count":
				binary.LittleEndian.PutUint16(wire[56:], 129)
			case "segment-range":
				put64(64+56+8, ^uint64(0)-16)
			case "dynamic-unmapped":
				put64(64+56+16, 0x500000)
			case "dynamic-duplicate":
				binary.LittleEndian.PutUint32(wire[64+112:], uint32(elf.PT_DYNAMIC))
			case "dynamic-unterminated":
				put64(0x270, uint64(elf.DT_DEBUG))
			case "strings-unmapped":
				put64(0x208, 0x500000)
			case "strings-oversized":
				put64(0x218, 1<<20+1)
			case "duplicate-string-table":
				put64(0x250, uint64(elf.DT_STRTAB))
			case "needed-path":
				wire[0x401] = '/'
			case "needed-empty":
				put64(0x228, 0)
			case "needed-duplicate":
				put64(0x238, 1)
			case "interpreter-changed":
				wire[0x301] = 'x'
			case "origin-flag":
				put64(0x258, 1)
			case "nodeflib-flag":
				put64(0x268, 0x800)
			case "overlapping-loads":
				binary.LittleEndian.PutUint32(wire[64+112:], uint32(elf.PT_LOAD))
				put64(64+112+8, 0)
				put64(64+112+16, 0x400000)
				put64(64+112+32, uint64(len(wire)))
				put64(64+112+40, uint64(len(wire)))
			}
			if got, err := readNativeRPMELFInputs(bytes.NewReader(wire), int64(len(wire))); err == nil || got != nil {
				t.Fatal("malformed native loader input was admitted", got, err)
			}
		})
	}
}
