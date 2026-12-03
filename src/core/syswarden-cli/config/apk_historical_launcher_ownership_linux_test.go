//go:build linux

package config

import (
	"encoding/json"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestAPKHistoricalLauncherOwnershipReceiptRequiresExplicitReview(t *testing.T) {
	sum := strings.Repeat("a", 64)
	for _, variant := range []string{"original", "legacy", "legacy-upgraded-receipt", "missing-original-approval", "replaced", "different-generation", "changed-role", "missing-source"} {
		t.Run(variant, func(t *testing.T) {
			q, prepared := historicalLauncherReceiptFixture(sum)
			receipt := prepared
			switch variant {
			case "legacy", "legacy-upgraded-receipt":
				q.Schema, q.Purpose, q.HistoricalOwnership = "syswarden-apk-launcher-targets/v2", "upgrade-direct-targets-only", nil
				if variant == "legacy" {
					for i := range receipt.Aliases {
						prepared.Aliases[i].Disposition = "retained-administrator"
						receipt.Aliases[i].Disposition = "retained-administrator"
					}
				}
			case "missing-original-approval":
				prepared.Aliases[0].Disposition = "retained-administrator"
			case "replaced":
				receipt.Aliases[1].Committed.Identity.Inode++
			case "different-generation":
				q.OriginalObjects.AliasHandleSHA256[0] = q.OriginalObjects.AliasHandleSHA256[1]
			case "changed-role":
				q.Aliases[1].LinkTarget = historicalAPKAliasTargets[0]
			case "missing-source":
				q.HistoricalOwnership.SourceManifestSHA256 = ""
			}
			raw, err := json.Marshal(q)
			if err != nil {
				t.Fatal(err)
			}
			complete := append(append([]byte(nil), raw...), '\n')
			digest := nativeDebtDigest(complete)
			plan := apkDebtExecutionPlan{LauncherTargets: raw, LauncherTargetsSHA256: digest}
			receipt.TargetProposalSHA256, prepared.TargetProposalSHA256 = digest, digest
			err = VerifyAPKLauncherTargetProposal(complete, sum, sum, digest)
			if err == nil {
				err = verifyHistoricalLauncherReceipt(plan, prepared, receipt)
			}
			want := variant == "original" || variant == "legacy"
			if (err == nil) != want {
				t.Fatalf("unexpected historical ownership decision: %v", err)
			}
		})
	}
}

func historicalLauncherReceiptFixture(sum string) (apkDebtLauncherTargetProposal, apkDebtLauncherReceipt) {
	q := apkDebtLauncherTargetProposal{Schema: APKHistoricalLauncherTargetSchema, Purpose: APKHistoricalLauncherTargetPurpose, OriginalSnapshotSHA256: sum, InventorySHA256: sum, HistoricalOwnership: &APKHistoricalLauncherOwnership{sum, sum, sum, "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="}, OriginalObjects: &apkDebtLauncherTargetObjects{BinNamesSHA256: sum, HandleSHA256: [2]string{sum, strings.Repeat("b", 64)}, AliasHandleSHA256: [2]string{strings.Repeat("c", 64), strings.Repeat("d", 64)}}}
	var prepared apkDebtLauncherReceipt
	for i, target := range historicalAPKAliasTargets {
		alias := apkDebtLauncherEvidence{Identity: nativeDebtFileIdentity{Device: 8, Inode: uint64(i + 1), Mode: syscall.S_IFLNK | 0777, Links: 1, Size: int64(len(target))}, LinkTarget: target}
		q.Aliases[i] = alias
		prepared.Aliases[i] = apkDebtLauncherEntry{Path: historicalAPKAliasPaths[i], Disposition: APKHistoricalLauncherDisposition, Original: alias, Committed: alias, ProductDependency: true}
	}
	return q, prepared
}

func TestAPKHistoricalLauncherQuarantineInventoryIsExact(t *testing.T) {
	for _, variant := range []string{"original", "legacy", "missing", "other-name", "wrong-role", "different-receipt", "other-generation", "duplicate-quarantine", "wrong-retirement"} {
		t.Run(variant, func(t *testing.T) {
			directory := t.TempDir()
			root, err := os.OpenRoot(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			info, err := root.Stat(".")
			if err != nil {
				t.Fatal(err)
			}
			owner, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				t.Fatal("fixture directory has no Linux ownership information")
			}
			r := &apkDebtReader{root: root, uid: owner.Uid, gid: owner.Gid, records: map[string][]byte{}, identities: map[string]os.FileInfo{}}
			targets, prepared := historicalLauncherReceiptFixture(strings.Repeat("a", 64))
			if variant == "legacy" {
				targets.Schema = "syswarden-apk-launcher-targets/v2"
				targets.Purpose = "upgrade-direct-targets-only"
				targets.HistoricalOwnership = nil
				for i := range prepared.Aliases {
					prepared.Aliases[i].Disposition = "retained-administrator"
				}
			}
			encoded, err := json.Marshal(targets)
			if err != nil {
				t.Fatal(err)
			}
			plan := apkDebtExecutionPlan{ManagedHookParent: &apkDebtManagedHookParent{}, LauncherTargets: encoded, LauncherTargetsSHA256: nativeDebtDigest(append(append([]byte(nil), encoded...), '\n'))}
			prepared.TargetProposalSHA256 = plan.LauncherTargetsSHA256
			receipt := prepared
			prepared.Purpose, receipt.Purpose = "prepared-launcher-custody", "committed-launcher-custody"
			apkDebtTestWrite(t, directory, "launcher-prepared.json", apkDebtTestJSON(t, prepared))
			wire := apkDebtTestJSON(t, receipt)
			digest := nativeDebtDigest(wire)
			apkDebtTestWrite(t, directory, "launcher-custody.json", wire)
			retirementDigest := digest
			if variant == "wrong-retirement" {
				retirementDigest = strings.Repeat("7", 64)
			}
			apkDebtTestWrite(t, directory, "launcher-retirement.json", apkDebtTestJSON(t, struct {
				Schema        string                  `json:"schema"`
				Purpose       string                  `json:"purpose"`
				ReceiptSHA256 string                  `json:"receipt_sha256"`
				Barrier       apkDebtLauncherEvidence `json:"barrier"`
			}{"syswarden-apk-launcher-custody/v1", "owned-launcher-retirement", retirementDigest, apkDebtLauncherEvidence{}}))
			names := []string{"launcher-quarantine-cli.json", "launcher-quarantine-tui.json"}
			for i, name := range names {
				q := apkDebtHistoricalLauncherQuarantine{"syswarden-apk-launcher-custody/v1", "owned-launcher-quarantine", digest, receipt.Aliases[i].Path, ".syswarden-apk-retire-" + strings.Repeat([]string{"c", "d"}[i], 32), receipt.Aliases[i].Committed}
				if i == 1 {
					switch variant {
					case "missing":
						continue
					case "other-name":
						q.Name = "administrator-link"
					case "wrong-role":
						q.Path = receipt.Aliases[0].Path
					case "different-receipt":
						q.ReceiptSHA256 = strings.Repeat("f", 64)
					case "other-generation":
						q.Evidence.Identity.Inode++
					case "duplicate-quarantine":
						q.Name = ".syswarden-apk-retire-" + strings.Repeat("c", 32)
					}
				}
				apkDebtTestWrite(t, directory, name, apkDebtTestJSON(t, q))
			}
			accepted, err := historicalLauncherRetirementInventory(r, plan)
			if variant == "legacy" {
				if err != nil || len(accepted) != 0 {
					t.Fatal("old proposal admitted new quarantine names")
				}
				return
			}
			if (err == nil) != (variant == "original") || err == nil && (len(accepted) != 2 || accepted[0] != names[0] || accepted[1] != names[1]) {
				t.Fatalf("unexpected quarantine decision: %v %v", accepted, err)
			}
		})
	}
}
