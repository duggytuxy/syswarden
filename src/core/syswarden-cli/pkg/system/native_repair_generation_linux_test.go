//go:build linux

package system

import (
	"maps"
	"strings"
	"testing"
)

func TestRepairReceiptRequiresReplacedLeavesAndPreservedDirectories(t *testing.T) {
	members := []nativeUpdateMember{{Kind: "parent", Path: "."}, {Kind: "file", Path: qualificationPackageCLIPath}, {Kind: "symlink", Path: "usr/local/bin/syswarden"}}
	before := map[string]debInstallObject{}
	for i, m := range members {
		before[m.Path] = debInstallObject{Generation: debFinishGeneration{Inode: uint64(i + 1)}, SHA256: strings.Repeat("a", 64)}
	}
	for _, state := range []string{"original", "unchanged-file", "unchanged-alias", "changed-directory", "missing", "extra"} {
		t.Run(state, func(t *testing.T) {
			after := maps.Clone(before)
			for _, m := range members[1:] {
				obj := after[m.Path]
				obj.Generation.Inode += 10
				after[m.Path] = obj
			}
			switch state {
			case "unchanged-file":
				after[members[1].Path] = before[members[1].Path]
			case "unchanged-alias":
				after[members[2].Path] = before[members[2].Path]
			case "changed-directory":
				obj := after["."]
				obj.AttributesSHA256 = "modified"
				after["."] = obj
			case "missing":
				delete(after, members[2].Path)
			case "extra":
				after["other"] = debInstallObject{}
			}
			if err := attestReinstalledDEBMembers(members, before, after); (err == nil) != (state == "original") {
				t.Fatalf("state %s: %v", state, err)
			}
		})
	}
	backend := debFinishDatabaseOrigin{}
	receipt, err := debRepairedReceipt(backend, before, strings.Repeat("c", 64))
	if err != nil {
		t.Fatal(err)
	}
	backend.Lock.Inode++
	other, err := debRepairedReceipt(backend, before, strings.Repeat("c", 64))
	if err != nil || other.InventorySHA256 == receipt.InventorySHA256 || other.CLIGenerationSHA256 != receipt.CLIGenerationSHA256 {
		t.Fatalf("database replacement was not separately bound: %v", err)
	}
}
