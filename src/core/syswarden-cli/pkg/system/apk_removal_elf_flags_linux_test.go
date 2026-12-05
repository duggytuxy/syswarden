//go:build linux

package system

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"
)

func TestAPKRemovalELFSymbolicLibraryPolicy(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "flags", true: "legacy-tag"}[legacy], func(t *testing.T) {
			wire := apkRemovalELFInputsFixture("/lib/ld-musl-x86_64.so.1")
			binary.LittleEndian.PutUint32(wire[64+2*56:], uint32(elf.PT_NULL))
			if legacy {
				binary.LittleEndian.PutUint64(wire[0x250:], uint64(elf.DT_SYMBOLIC))
				binary.LittleEndian.PutUint64(wire[0x258:], 0)
			} else {
				binary.LittleEndian.PutUint64(wire[0x258:], uint64(elf.DF_SYMBOLIC|elf.DF_BIND_NOW))
			}
			want := uint64(elf.DF_SYMBOLIC)
			if !legacy {
				want |= uint64(elf.DF_BIND_NOW)
			}
			got, err := readNativeAPKELFInputs(bytes.NewReader(wire), int64(len(wire)))
			if err != nil || got.Flags != want {
				t.Fatal("musl shared-library symbolic input was not preserved", got, err)
			}
			if got, err := readNativeRPMELFInputs(bytes.NewReader(wire), int64(len(wire))); err == nil || got != nil {
				t.Fatal("musl policy broadened RPM admission")
			}
			binary.LittleEndian.PutUint32(wire[64+2*56:], uint32(elf.PT_INTERP))
			if got, err := readNativeAPKELFInputs(bytes.NewReader(wire), int64(len(wire))); err == nil || got != nil {
				t.Fatal("library-only symbolic semantics admitted for an entry executable")
			}
		})
	}
}

func TestAPKRemovalELFLegacyStartupFlagsRemainExplicit(t *testing.T) {
	for _, policy := range []string{"/lib/ld-musl-x86_64.so.1", "/lib64/ld-linux-x86-64.so.2"} {
		wire := apkRemovalELFInputsFixture(policy)
		binary.LittleEndian.PutUint64(wire[0x250:], uint64(elf.DT_TEXTREL))
		binary.LittleEndian.PutUint64(wire[0x258:], 0)
		if got, err := readNativeLoaderELFInputs(bytes.NewReader(wire), int64(len(wire)), policy); err == nil || got != nil {
			t.Fatal("legacy text relocations bypassed the flag refusal", policy)
		}
		binary.LittleEndian.PutUint64(wire[0x250:], uint64(elf.DT_BIND_NOW))
		got, err := readNativeLoaderELFInputs(bytes.NewReader(wire), int64(len(wire)), policy)
		if err != nil || got.Flags != uint64(elf.DF_BIND_NOW) {
			t.Fatal("legacy immediate binding was not preserved", got, err)
		}
	}
}
