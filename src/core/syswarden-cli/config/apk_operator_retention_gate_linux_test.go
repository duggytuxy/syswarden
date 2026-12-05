//go:build linux

package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestAPKOperatorRetentionRetiredGateAfterNativeErasure(t *testing.T) {
	for _, scenario := range []string{"absent-original", "ordinary-reader", "original-present", "replacement-present", "different-retired-parent", "different-directory-mode", "different-surviving-parent", "new-alternate-directory", "other-original-hook", "different-hook-digest", "unfenced", "active", "transferred", "missing-enrolled-original"} {
		t.Run(scenario, func(t *testing.T) {
			host, journal := t.TempDir(), t.TempDir()
			for _, path := range []string{operatorRetentionGateDirectory, "lib/apk", apkDebtRoot} {
				if err := os.MkdirAll(filepath.Join(host, path), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(filepath.Join(host, operatorRetentionGateDirectory), 0755); err != nil { // #nosec G302 -- The recorded APK directory in this private fixture is mode 0755.
				t.Fatal(err)
			}
			identity := func(path string) nativeDebtFileIdentity {
				t.Helper()
				info, err := os.Lstat(filepath.Join(host, path))
				if err != nil {
					t.Fatal(err)
				}
				id, err := apkDebtIdentity(info)
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			hooks := apkDebtNativeHookProposal{}
			for _, path := range []string{".", "etc", "etc/apk", operatorRetentionGateDirectory, "lib", "lib/apk"} {
				hooks.Entries = append(hooks.Entries, apkDebtTransitionHostEntry{Path: path, Identity: identity(path)})
			}
			hooks.Entries = append(hooks.Entries, apkDebtTransitionHostEntry{Path: "lib/apk/commit_hooks.d", Absent: true})
			plan := apkDebtExecutionPlan{Schema: apkDebtSchema, SourceExecutableFence: nativeDebtHistoricalFence}
			retired := apkDebtTerminalGateRetirement{Schema: apkDebtSchema, Name: "syswarden-transition-v1", Parent: identity(operatorRetentionGateDirectory)}
			gate := filepath.Join(host, operatorRetentionGateDirectory)
			if scenario != "original-present" {
				// Retain the old inode so a new name cannot accidentally reuse it.
				if err := os.Rename(gate, filepath.Join(host, "original-directory")); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "replacement-present":
				if err := os.Mkdir(gate, 0700); err != nil {
					t.Fatal(err)
				}
			case "different-retired-parent":
				retired.Parent.Inode++
			case "different-directory-mode":
				retired.Parent.Mode = (retired.Parent.Mode &^ 0777) | 0700
				hooks.Entries[3].Identity.Mode = retired.Parent.Mode
			case "different-surviving-parent":
				hooks.Entries[2].Identity.Inode++
			case "new-alternate-directory":
				if err := os.Mkdir(filepath.Join(host, "lib/apk/commit_hooks.d"), 0700); err != nil {
					t.Fatal(err)
				}
			case "other-original-hook":
				hooks.Entries = append(hooks.Entries, apkDebtTransitionHostEntry{Path: operatorRetentionGateDirectory + "/administrator"})
			case "unfenced":
				plan.SourceExecutableFence = ""
			case "missing-enrolled-original":
				plan.HookDirectoryOrigin = &APKHookDirectoryOrigin{Schema: APKHookDirectoryOriginSchema, Disposition: APKHookDirectoryDisposition}
			case "active":
				plan.RuntimeActivationPending = true
			case "transferred":
				plan.LauncherTransferSHA256 = nativeDebtDigest([]byte("distinct lineage"))
			}
			plan.NativeHooks = bytes.TrimSuffix(apkDebtTestJSON(t, hooks), []byte("\n"))
			plan.NativeHooksSHA256 = apkDebtJSONDigest(hooks)
			if scenario == "different-hook-digest" {
				plan.NativeHooksSHA256 = nativeDebtDigest(nil)
			}
			raw := apkDebtTestJSON(t, plan)
			if scenario == "ordinary-reader" {
				raw = nil
			}
			apkDebtTestWrite(t, journal, "execution-approval.json", []byte("{}\n"))
			apkDebtTestWrite(t, journal, "terminal-retire-gate.json", apkDebtTestJSON(t, retired))
			dispatcher := apkDebtTerminalGateRetirement{Name: "active-hook", Parent: identity(apkDebtRoot)}
			apkDebtTestWrite(t, journal, "terminal-retire-dispatcher.json", apkDebtTestJSON(t, dispatcher))
			root, err := os.OpenRoot(journal)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			owner := identity(".")
			err = verifyAPKDebtRetirementParents(root, host, owner.UID, owner.GID, &apkOperatorRetentionJournal{executionRaw: raw})
			if accepted := scenario == "absent-original" || scenario == "original-present"; accepted != (err == nil) {
				t.Fatalf("unexpected gate disposition: %v", err)
			}
		})
	}
}
