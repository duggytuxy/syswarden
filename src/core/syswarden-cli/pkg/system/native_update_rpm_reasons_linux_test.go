//go:build linux

package system

import (
	"bytes"
	"strings"
	"testing"
)

func TestNativeUpdateRPMReasonWitnessPreservesEveryInstalledInstance(t *testing.T) {
	database := []string{"gpg-pubkey\tinstalled\tkey-1\t(none)", "syswarden-base\tinstalled\t5.00.0-1\tx86_64", "shared-lib\tinstalled\t1-2\tx86_64", "shared-lib\tinstalled\t1-2\ti686", "kernel-core\tinstalled\t1-1\tx86_64", "kernel-core\tinstalled\t2-1\tx86_64"}
	raw := []byte("syswarden-base\t0\t5.00.0\t1\tx86_64\tuser\nshared-lib\t0\t1\t2\tx86_64\tdependency\nshared-lib\t0\t1\t2\ti686\tdependency\nkernel-core\t1\t1\t1\tx86_64\tgroup\nkernel-core\t1\t2\t1\tx86_64\tgroup\n")
	before, err := nativeUpdateRPMReasons(raw, database, "syswarden-base", "5.00.0-1")
	if err != nil {
		t.Fatal(err)
	}
	afterDB := append([]string(nil), database...)
	afterDB[1] = strings.Replace(afterDB[1], "5.00.0", "5.00.1", 1)
	afterRaw := bytes.Replace(raw, []byte("5.00.0"), []byte("5.00.1"), 1)
	after, err := nativeUpdateRPMReasons(afterRaw, afterDB, "syswarden-base", "5.00.1-1")
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("version-only payload update lost the original reason", err)
	}
	changed, err := nativeUpdateRPMReasons(bytes.Replace(raw, []byte("\tuser\n"), []byte("\tdependency\n"), 1), database, "syswarden-base", "5.00.0-1")
	if err != nil || bytes.Equal(before, changed) {
		t.Fatal("selected package reason drift was hidden", err)
	}
	changed, err = nativeUpdateRPMReasons(bytes.Replace(raw, []byte("kernel-core\t1"), []byte("kernel-core\t2"), 1), database, "syswarden-base", "5.00.0-1")
	if err != nil || bytes.Equal(before, changed) {
		t.Fatal("unrelated package epoch drift was hidden", err)
	}
	for name, candidate := range map[string][]byte{
		"missing-instance":   bytes.Replace(raw, []byte("shared-lib\t0\t1\t2\ti686\tdependency\n"), nil, 1),
		"duplicate-instance": append(append([]byte(nil), raw...), []byte("shared-lib\t0\t1\t2\ti686\tuser\n")...),
		"selected-epoch":     bytes.Replace(raw, []byte("syswarden-base\t0"), []byte("syswarden-base\t1"), 1),
		"selected-version":   bytes.Replace(raw, []byte("5.00.0"), []byte("5.00.9"), 1),
		"unexpanded-reason":  bytes.Replace(raw, []byte("\tuser\n"), []byte("\t%{reason}\n"), 1),
		"truncated":          raw[:len(raw)-1],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := nativeUpdateRPMReasons(candidate, database, "syswarden-base", "5.00.0-1"); err == nil {
				t.Fatal("incomplete reason witness accepted")
			}
		})
	}
}
