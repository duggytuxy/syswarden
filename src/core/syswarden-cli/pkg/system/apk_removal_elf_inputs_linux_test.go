//go:build linux

package system

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"reflect"
	"testing"
)

func apkRemovalELFInputsFixture(interpreter string) []byte {
	wire := nativeRPMELFInputsFixture()
	clear(wire[0x300:0x400])
	copy(wire[0x300:], interpreter+"\x00")
	binary.LittleEndian.PutUint64(wire[64+2*56+32:], uint64(len(interpreter)+1))
	binary.LittleEndian.PutUint64(wire[64+2*56+40:], uint64(len(interpreter)+1))
	return wire
}

func TestAPKRemovalELFInterpreterPoliciesRemainSeparate(t *testing.T) {
	for _, test := range []struct {
		name, interpreter string
		apk, rpm          bool
	}{
		{"musl", "/lib/ld-musl-x86_64.so.1", true, false},
		{"glibc", "/lib64/ld-linux-x86-64.so.2", false, true},
		{"foreign-directory", "/tmp/ld-musl-x86_64.so.1", false, false},
		{"foreign-name", "/lib/ld-musl-x86_64.so.2", false, false},
		{"relative", "lib/ld-musl-x86_64.so.1", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			wire := apkRemovalELFInputsFixture(test.interpreter)
			before := append([]byte(nil), wire...)
			apk, aerr := readNativeAPKELFInputs(bytes.NewReader(wire), int64(len(wire)))
			rpm, rerr := readNativeRPMELFInputs(bytes.NewReader(wire), int64(len(wire)))
			if (aerr == nil) != test.apk || (rerr == nil) != test.rpm || !bytes.Equal(wire, before) {
				t.Fatal("interpreter policy crossed or input bytes changed", apk, aerr, rpm, rerr)
			}
			if test.apk && (apk.Interpreter != test.interpreter || !reflect.DeepEqual(apk.Needed, []string{"libc.so.6", "libpopt.so.0"})) {
				t.Fatal("loader segment inputs changed", apk)
			}
		})
	}
}

func TestAPKRemovalELFRefusesSearchOverrides(t *testing.T) {
	for _, tag := range []uint64{uint64(elf.DT_RPATH), uint64(elf.DT_RUNPATH), 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff} {
		wire := apkRemovalELFInputsFixture("/lib/ld-musl-x86_64.so.1")
		binary.LittleEndian.PutUint64(wire[0x250:], tag)
		if result, err := readNativeAPKELFInputs(bytes.NewReader(wire), int64(len(wire))); err == nil || result != nil {
			t.Fatal("musl input admitted an unreviewed search or audit hook", tag)
		}
	}
	wire := apkRemovalELFInputsFixture("/lib/ld-musl-x86_64.so.1")
	if result, err := readNativeLoaderELFInputs(bytes.NewReader(wire), int64(len(wire)), "/tmp/loader"); err == nil || result != nil {
		t.Fatal("unreviewed interpreter policy admitted")
	}
}
