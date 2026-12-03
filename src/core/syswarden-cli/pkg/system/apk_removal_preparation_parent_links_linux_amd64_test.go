//go:build linux && amd64

package system

import (
	"strings"
	"testing"
)

// Data-only shape validation: a retained directory can have one link, as on
// Btrfs. This does not construct actual manager or journal authority.
func TestAPKPreparationManagerParentNonzeroLinks(t *testing.T) {
	scope := apkPreparationDataScope()
	for _, links := range []uint64{0, 1, 2} {
		state := apkRemovalPreparationJournalState{}
		if err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "manager-names", Index: -1}); err != nil {
			t.Fatal(err)
		}
		row := apkRemovalManagerMutexRecord{Path: scope.Services.Inputs[0].Path, Original: scope.Services.Inputs[0],
			Held:   apkTransitionIdentity{Device: 1, Inode: 20, Mode: 0100600, Links: 1},
			Parent: apkTransitionIdentity{Device: 1, Inode: 5, Mode: 0040755, Links: links}, MountID: 1, FDInfoSHA256: strings.Repeat("b", 64)}
		err := state.advance(scope, apkRemovalPreparationJournalRequest{Operation: "manager-created", Index: 0, Manager: &row})
		if links == 0 {
			if err == nil {
				t.Fatal("unlinked parent accepted")
			}
		} else if err != nil {
			t.Fatalf("protected parent with %d links refused: %v", links, err)
		}
	}
}
