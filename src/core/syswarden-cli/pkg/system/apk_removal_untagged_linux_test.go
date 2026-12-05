//go:build linux

package system

import (
	"bytes"
	"testing"
)

func TestAPKRemovalUntaggedInputsPreserveOriginals(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			selected, world, database, _, _ := apkRemovalTestState(name)
			world = bytes.ReplaceAll(world, []byte("@local"), nil)
			// A file named s: is not an installed-record repository tag.
			database = bytes.Replace(database, []byte("R:syswarden-cli\n"), []byte("R:syswarden-cli\nR:s:\n"), 1)
			originalWorld, originalDatabase := bytes.Clone(world), bytes.Clone(database)
			if err := attestAPKRemovalUntaggedInputs(world, database, selected); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(world, originalWorld) || !bytes.Equal(database, originalDatabase) {
				t.Fatal("input observation changed original authority")
			}
		})
	}
}

func TestAPKRemovalUntaggedInputsRefuseTagSources(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		for _, kind := range []string{"world-tag", "world-empty-tag", "world-tagged-conflict", "installed-product-tag", "installed-foreign-tag", "installed-empty-tag", "installed-repeated-tag", "malformed-world", "malformed-database", "wrong-identity"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				selected, world, database, _, _ := apkRemovalTestState(name)
				world = bytes.ReplaceAll(world, []byte("@local"), nil)
				switch kind {
				case "world-tag":
					world = append(world, []byte("other@edge\n")...)
				case "world-empty-tag":
					world = append(world, []byte("other@\n")...)
				case "world-tagged-conflict":
					world = append(world, []byte("!other@edge\n")...)
				case "installed-product-tag":
					database = bytes.Replace(database, []byte("P:"+name+"\n"), []byte("P:"+name+"\ns:edge\n"), 1)
				case "installed-foreign-tag":
					database = bytes.Replace(database, []byte("P:libexample\n"), []byte("P:libexample\ns:edge\n"), 1)
				case "installed-empty-tag":
					database = bytes.Replace(database, []byte("P:libexample\n"), []byte("P:libexample\ns:\n"), 1)
				case "installed-repeated-tag":
					database = bytes.Replace(database, []byte("P:libexample\n"), []byte("P:libexample\ns:edge\ns:local\n"), 1)
				case "malformed-world":
					world = nil
				case "malformed-database":
					database = nil
				case "wrong-identity":
					selected.APKChecksum = "Q1AQAAAAAAAAAAAAAAAAAAAAAAAAA="
				}
				originalWorld, originalDatabase := bytes.Clone(world), bytes.Clone(database)
				if err := attestAPKRemovalUntaggedInputs(world, database, selected); err == nil {
					t.Fatal("tagged or unbound input was accepted")
				}
				if !bytes.Equal(world, originalWorld) || !bytes.Equal(database, originalDatabase) {
					t.Fatal("refusal changed administrator authority")
				}
			})
		}
	}
}
