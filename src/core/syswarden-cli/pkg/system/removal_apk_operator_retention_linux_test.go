//go:build linux

package system

import (
	"strings"
	"syscall"
	"testing"

	"syswarden-cli/config"
)

func TestErasedAPKOperatorConfigurationRequiresOriginalNativeDisposition(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			selected, originalWorld, originalDatabase, world, database := apkRemovalTestState(name)
			makeEntry := func(n string, raw []byte) apkTransitionHostEntry {
				return apkTransitionHostEntry{Path: n, Identity: apkTransitionIdentity{Mode: syscall.S_IFREG | 0644, Inode: 81, Links: 1, Size: int64(len(raw))}, Content: raw}
			}
			entries := []apkTransitionHostEntry{makeEntry("etc/apk/world", originalWorld), makeEntry("lib/apk/db/installed", originalDatabase)}
			for _, tc := range []string{"original", "other-world", "reappeared", "different-database", "duplicate", "foreign-identity", "changed-package-checksum", "different-version"} {
				t.Run(tc, func(t *testing.T) {
					files := append([]apkTransitionHostEntry{}, entries...)
					w, db, checksum := world, database, selected.APKChecksum
					observed := &config.APKOperatorRetentionSnapshot{Installed: originalDatabase, CandidateVersion: selected.InstalledVersion}
					switch tc {
					case "other-world":
						w = append(append([]byte{}, w...), []byte("extra\n")...)
					case "reappeared":
						db = originalDatabase
					case "different-database":
						observed.Installed = database
					case "duplicate":
						files = append(files, files[0])
					case "foreign-identity":
						files[0].Identity.Links = 2
					case "changed-package-checksum":
						checksum = "Q1BAAAAAAAAAAAAAAAAAAAAAAAAAA="
					case "different-version":
						observed.CandidateVersion = "v5.00.2"
					}
					raw, err := apkExecutionJSON(files)
					if err != nil {
						t.Fatal(err)
					}
					observed.HostSnapshot = raw
					err = verifyErasedAPKRegistration(observed, checksum, w, db, false)
					if (err == nil) != (tc == "original") {
						t.Fatalf("%s: %v", tc, err)
					}
				})
			}
		})
	}
}

func TestErasedAPKOperatorRecoveryRequiresFixedPrivateExecutable(t *testing.T) {
	base := apkRecoveryParent + "/apk-payload-" + strings.Repeat("a", 64)
	want := base + "/bin/syswarden-cli"
	if got, err := erasedAPKRecoveryArchive(want); err != nil || got != base {
		t.Fatal(got, err)
	}
	for _, path := range []string{"/opt/syswarden/bin/syswarden-cli", want + " (deleted)", want + "-copy", strings.Replace(want, "apk-payload-", "apk-payload-A", 1), base + "/bin/../bin/syswarden-cli", base + "/syswarden-cli"} {
		if _, err := erasedAPKRecoveryArchive(path); err == nil {
			t.Fatal("accepted different executable", path)
		}
	}
}

func TestErasedAPKOperatorRetentionRecognizesOnlyRegisteredProductHook(t *testing.T) {
	const nativeSHA1 = "Q1i8NcvQRRjiaF7y7UNZwCtTUnM/8="
	const nativeSHA256160 = "Q1O7z5kyiwQs3RzdYy7u5WAyRdmgY="
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			for _, scenario := range []string{"exact", "sha256-160", "missing-hook", "other-leaf", "other-package", "other-mode", "other-owner", "changed-content", "ambiguous-flags", "different-world", "changed-foreign-record"} {
				t.Run(scenario, func(t *testing.T) {
					selected, originalWorld, originalDB, world, db := apkRemovalTestState(name)
					mode, digest := "0:0:755", nativeSHA1
					original := strings.Replace(string(originalDB), "f:S\n", "", 1)
					switch scenario {
					case "sha256-160":
						original, digest = string(originalDB), nativeSHA256160
					case "other-mode":
						mode = "0:0:644"
					case "other-owner":
						mode = "40:0:755"
					case "changed-content":
						digest = apkRemovalTestChecksum
					case "ambiguous-flags":
						original = strings.Replace(original, "R:syswarden-cli", "f:SS\nR:syswarden-cli", 1)
					case "different-world":
						world = append(world, []byte("different\n")...)
					case "changed-foreign-record":
						db = []byte(strings.Replace(string(db), "D:libexample=2", "D:libexample=3", 1))
					}
					block := "F:etc/apk/commit_hooks.d\n"
					if scenario != "missing-hook" {
						block += "R:syswarden-recovery\na:" + mode + "\nZ:" + digest + "\n"
					}
					if scenario == "other-leaf" {
						block += "R:other-hook\n"
					}
					original = strings.Replace(original, "R:syswarden-cli\n", "R:syswarden-cli\n"+block, 1)
					if scenario == "other-package" {
						const member = "D:libexample=2\n"
						const other = member + "F:etc/apk/commit_hooks.d\n"
						original = strings.Replace(original, member, other, 1)
						db = []byte(strings.Replace(string(db), member, other, 1))
					}
					var snapshot []apkTransitionHostEntry
					for _, v := range []struct {
						path string
						data []byte
					}{{"etc/apk/world", originalWorld}, {"lib/apk/db/installed", []byte(original)}} {
						snapshot = append(snapshot, apkTransitionHostEntry{Path: v.path, Identity: apkTransitionIdentity{Mode: syscall.S_IFREG | 0644, Inode: 81, Links: 1, Size: int64(len(v.data))}, Content: v.data})
					}
					raw, err := apkExecutionJSON(snapshot)
					if err != nil {
						t.Fatal(err)
					}
					observed := &config.APKOperatorRetentionSnapshot{HostSnapshot: raw, Installed: []byte(original), CandidateVersion: selected.InstalledVersion}
					err = verifyErasedAPKRegistration(observed, selected.APKChecksum, world, db, true)
					if accepted := scenario == "exact" || scenario == "sha256-160"; accepted != (err == nil) {
						t.Fatalf("unexpected native registration disposition: %v", err)
					}
				})
			}
		})
	}
}

func TestInstalledAPKRetentionPayloadRequiresOriginalSignedInventory(t *testing.T) {
	for _, variant := range []string{"original", "wrong-sha", "changed-mode", "missing-member", "unreviewed-file", "duplicate-member", "different-cli"} {
		t.Run(variant, func(t *testing.T) {
			digest := strings.Repeat("a", 64)
			member := apkTransitionMember{Stream: "apk-data", Path: qualificationPackageCLIPath, Size: 9, Mode: 0750, SHA256: digest}
			inventory := []apkTransitionMember{member}
			files := []apkLauncherPayloadFile{{Path: qualificationPackageCLIPath, SHA256: digest, Identity: apkTransitionIdentity{Inode: 5, Mode: syscall.S_IFREG | 0750, Size: 9}}}
			switch variant {
			case "wrong-sha":
				files[0].SHA256 = strings.Repeat("b", 64)
			case "changed-mode":
				files[0].Identity.Mode = syscall.S_IFREG | 0755
			case "missing-member":
				inventory = nil
			case "unreviewed-file":
				files = append(files, apkLauncherPayloadFile{Path: "etc/operator"})
			case "duplicate-member":
				inventory = append(inventory, member)
			case "different-cli":
				digest = strings.Repeat("f", 64)
			}
			cli, err := verifyInstalledAPKRetentionPayload(inventory, files, digest)
			if (err == nil) != (variant == "original") || err == nil && cli != files[0].Identity {
				t.Fatalf("unexpected installed payload decision: %v", err)
			}
		})
	}
}
