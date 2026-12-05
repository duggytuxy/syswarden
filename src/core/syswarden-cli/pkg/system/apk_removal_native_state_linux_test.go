//go:build linux

package system

import (
	"bytes"
	"strings"
	"testing"
)

const apkRemovalTestChecksum = "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="

func apkRemovalTestState(name string) (apkRemovalNativeIdentity, []byte, []byte, []byte, []byte) {
	selected := apkRemovalNativeIdentity{name, "v5.00.1", apkRemovalTestChecksum}
	product := "P:" + name + "\nV:5.00.1-r0\nA:x86_64\nC:" + apkRemovalTestChecksum + "\nf:S\nF:opt/syswarden/bin\nR:syswarden-cli\n"
	foreign := "P:administrator-package\nV:1.0-r0\nA:x86_64\nC:" + apkRemovalTestChecksum + "\nD:libexample=2\n"
	dependency := "P:libexample\nV:2-r0\nA:x86_64\nC:" + apkRemovalTestChecksum + "\n"
	beforeDatabase := []byte(foreign + "\n" + product + "\n" + dependency + "\n")
	afterDatabase := []byte(dependency + "\n" + foreign + "\n")
	beforeWorld := []byte("administrator-package@local=1.0-r0\n" + name + "><" + apkRemovalTestChecksum + "\nlibexample=2\n")
	afterWorld := []byte("administrator-package@local=1.0-r0\nlibexample=2\n")
	return selected, beforeWorld, beforeDatabase, afterWorld, afterDatabase
}

func TestAPKRemovalNativeStateRetainsBothIdentityBoundaries(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			selected, beforeWorld, beforeDatabase, afterWorld, afterDatabase := apkRemovalTestState(name)
			inputs := [][]byte{beforeWorld, beforeDatabase, afterWorld, afterDatabase}
			copies := make([][]byte, len(inputs))
			for index := range inputs {
				copies[index] = bytes.Clone(inputs[index])
			}
			if err := attestAPKRemovalNativeState(beforeWorld, beforeDatabase, afterWorld, afterDatabase, selected); err != nil {
				t.Fatal(err)
			}
			for index := range inputs {
				if !bytes.Equal(inputs[index], copies[index]) {
					t.Fatalf("read-only observation modified input %d", index)
				}
			}
			// Native database order may change. Unrelated record bytes may not.
			foreignWorld := []byte("administrator-package@local=1.0-r0\r\n\n syswarden-extra=7\t\nlibexample=2")
			owned := []byte(name + "><" + apkRemovalTestChecksum + "\n")
			if err := attestAPKRemovalNativeState(append(bytes.Clone(owned), foreignWorld...), beforeDatabase, foreignWorld, afterDatabase, selected); err != nil {
				t.Fatalf("unchanged unrelated raw constraints were rejected: %v", err)
			}
		})
	}
}

func TestAPKRemovalNativeStateRefusesCollateralChanges(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		for _, testCase := range []string{"removed-dependency", "new-dependency", "changed-version", "changed-dependency", "changed-file", "same-count-replacement", "remaining-product", "duplicate-package", "malformed-record", "direct-product-alias"} {
			t.Run(name+"/"+testCase, func(t *testing.T) {
				selected, beforeWorld, beforeDatabase, afterWorld, afterDatabase := apkRemovalTestState(name)
				switch testCase {
				case "removed-dependency":
					afterDatabase = bytes.SplitN(afterDatabase, []byte("\n\n"), 2)[1]
				case "new-dependency":
					afterDatabase = append(afterDatabase, []byte("P:unapproved\nV:1-r0\n\n")...)
				case "changed-version":
					afterDatabase = bytes.Replace(afterDatabase, []byte("V:2-r0"), []byte("V:3-r0"), 1)
				case "changed-dependency":
					afterDatabase = bytes.Replace(afterDatabase, []byte("D:libexample=2"), []byte("D:libexample>=2"), 1)
				case "changed-file":
					afterDatabase = bytes.Replace(afterDatabase, []byte("D:libexample=2\n"), []byte("D:libexample=2\nF:etc\nR:foreign.conf\n"), 1)
				case "same-count-replacement":
					afterDatabase = bytes.Replace(afterDatabase, []byte("P:libexample\n"), []byte("P:other-library\n"), 1)
				case "remaining-product":
					afterDatabase = beforeDatabase
				case "duplicate-package":
					afterDatabase = append(afterDatabase, afterDatabase...)
				case "malformed-record":
					afterDatabase = append(afterDatabase, []byte("P:broken\n\n")...)
				case "direct-product-alias":
					afterDatabase = bytes.Replace(afterDatabase, []byte("D:libexample=2\n"), []byte("D:libexample=2\nF:usr/local/bin\nR:syswarden\n"), 1)
				}
				if err := attestAPKRemovalNativeState(beforeWorld, beforeDatabase, afterWorld, afterDatabase, selected); err == nil {
					t.Fatal("collateral native change was accepted")
				}
			})
		}
	}
}

func TestAPKRemovalNativeStateRefusesAmbiguousOriginalAuthority(t *testing.T) {
	for _, testCase := range []string{"unknown-name", "empty-version", "wrong-version", "wrong-checksum", "bad-checksum", "wrong-architecture", "broken-registration", "missing-product", "other-identity", "duplicate-product", "empty-database", "empty-result", "oversized-world"} {
		t.Run(testCase, func(t *testing.T) {
			selected, beforeWorld, beforeDatabase, afterWorld, afterDatabase := apkRemovalTestState(baseNativePackageName)
			switch testCase {
			case "unknown-name":
				selected.PackageName = "syswarden-extra"
			case "empty-version":
				selected.InstalledVersion = ""
			case "wrong-version":
				selected.InstalledVersion = "v5.00.0"
			case "wrong-checksum":
				selected.APKChecksum = "Q1AQAAAAAAAAAAAAAAAAAAAAAAAAA="
			case "bad-checksum":
				selected.APKChecksum = "Q1invalid"
			case "wrong-architecture":
				beforeDatabase = bytes.ReplaceAll(beforeDatabase, []byte("A:x86_64"), []byte("A:unknown"))
			case "broken-registration":
				beforeDatabase = bytes.Replace(beforeDatabase, []byte("f:S"), []byte("f:SF"), 1)
			case "missing-product":
				beforeDatabase = afterDatabase
			case "other-identity":
				beforeDatabase = append(beforeDatabase, []byte("P:syswarden\nV:5.00.1-r0\n\n")...)
			case "duplicate-product":
				beforeDatabase = append(beforeDatabase, beforeDatabase...)
			case "empty-database":
				beforeDatabase = nil
			case "empty-result":
				afterDatabase = nil
			case "oversized-world":
				beforeWorld = bytes.Repeat([]byte("x"), (1<<20)+1)
			}
			if err := attestAPKRemovalNativeState(beforeWorld, beforeDatabase, afterWorld, afterDatabase, selected); err == nil {
				t.Fatal("ambiguous original or terminal state was accepted")
			}
		})
	}
}

func TestAPKRemovalWorldRequiresExactlyOwnedBytes(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		for _, testCase := range []string{"unversioned", "version-constraint", "conflict", "leading-space", "leading-tab", "leading-vertical-tab", "leading-form-feed", "duplicate", "other-identity", "changed-checksum", "missing", "missing-final-newline", "nul", "reordered", "trimmed-foreign", "removed-foreign", "added-foreign", "remaining-world"} {
			t.Run(name+"/"+testCase, func(t *testing.T) {
				selected, beforeWorld, beforeDatabase, afterWorld, afterDatabase := apkRemovalTestState(name)
				owned := name + "><" + apkRemovalTestChecksum + "\n"
				replace := func(value string) { beforeWorld = bytes.Replace(beforeWorld, []byte(owned), []byte(value), 1) }
				switch testCase {
				case "unversioned":
					replace(name + "\n")
				case "version-constraint":
					replace(name + "=5.00.1-r0\n")
				case "conflict":
					replace("!" + name + "\n")
				case "leading-space":
					replace(" " + owned)
				case "leading-tab":
					replace("\t" + owned)
				case "leading-vertical-tab":
					replace("\v" + owned)
				case "leading-form-feed":
					replace("\f" + owned)
				case "duplicate":
					replace(owned + owned)
				case "other-identity":
					replace(owned + "syswarden\nsyswarden-base\n")
				case "changed-checksum":
					replace(strings.Replace(owned, apkRemovalTestChecksum, "Q1AQAAAAAAAAAAAAAAAAAAAAAAAAA=", 1))
				case "missing":
					replace("")
				case "missing-final-newline":
					beforeWorld = []byte(strings.TrimSuffix(owned, "\n"))
					afterWorld = nil
				case "nul":
					beforeWorld = append(beforeWorld, 0)
				case "reordered":
					afterWorld = []byte("libexample=2\nadministrator-package@local=1.0-r0\n")
				case "trimmed-foreign":
					afterWorld = bytes.TrimSuffix(afterWorld, []byte("\n"))
				case "removed-foreign":
					afterWorld = []byte("administrator-package@local=1.0-r0\n")
				case "added-foreign":
					afterWorld = append(afterWorld, []byte("unapproved\n")...)
				case "remaining-world":
					afterWorld = beforeWorld
				}
				if err := attestAPKRemovalNativeState(beforeWorld, beforeDatabase, afterWorld, afterDatabase, selected); err == nil {
					t.Fatal("unproven world projection was accepted")
				}
			})
		}
	}
}
