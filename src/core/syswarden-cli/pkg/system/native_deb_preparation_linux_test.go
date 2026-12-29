//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

func TestDEBPreparedOriginalMarkerAndInstallation(t *testing.T) {
	for _, failure := range []string{"none", "historical", "staged", "finalizing", "deferred", "origin", "package", "marker", "directory", "missing", "commitment", "installation-directory"} {
		t.Run(failure, func(t *testing.T) {
			parent := t.TempDir()
			state := filepath.Join(parent, "state")
			store := filepath.Join(parent, "receipts")
			for _, p := range []string{state, store} {
				if err := os.Mkdir(p, 0700); err != nil {
					t.Fatal(err)
				}
			}
			custody, err := openExistingPinnedServiceDirectory(store)
			if err != nil {
				t.Fatal(err)
			}
			defer custody.close()
			original := debPreparedSource{"syswarden-base", strings.Repeat("a", 64)}
			marker := filepath.Join(state, removalTombstoneName)
			put := func(path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(RemovalTombstoneRecord), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := debPreparedMarker(custody, state, original, false)
			if err != nil || before != nil {
				t.Fatalf("clean registration unexpectedly has preparation: %v %v", before, err)
			}
			negative := map[string]string{"historical": marker, "staged": marker + ".new", "deferred": filepath.Join(state, "removed-awaiting-purge-v1"), "finalizing": filepath.Join(parent, removalFinalizingName)}
			if path, early := negative[failure]; early {
				put(path)
				first, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				for _, create := range []bool{false, true} {
					if _, err := debPreparedMarker(custody, state, original, create); err == nil {
						t.Fatal("unproven marker accepted")
					}
				}
				after, err := os.Stat(path)
				if err != nil || !os.SameFile(first, after) {
					t.Fatal("unproven marker changed", err)
				}
				if receipt, err := readDebPreparedBarrier(custody); err != nil || receipt != nil {
					t.Fatal("retrospective preparation issued", err)
				}
				return
			}
			issued, err := debPreparedMarker(custody, state, original, true)
			if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
				t.Skipf("filesystem does not support persistent generation: %v", err)
			}
			if err != nil || issued == nil {
				t.Fatal("issue original preparation", err)
			}
			read, err := debPreparedMarker(custody, state, original, false)
			if err != nil || read == nil || *read != *issued {
				t.Fatal("native handoff did not recognize the original", err)
			}
			switch failure {
			case "none":
				again, err := debPreparedMarker(custody, state, original, true)
				if err != nil || again == nil || *again != *issued {
					t.Fatal("unchanged retry", err)
				}
				return
			case "origin":
				original.SHA256 = strings.Repeat("b", 64)
			case "package":
				original.Package = "syswarden"
			case "marker", "missing":
				if err := os.Rename(marker, marker+".original"); err != nil {
					t.Fatal(err)
				}
				if failure == "marker" {
					put(marker)
				}
			case "directory":
				if err := os.Rename(state, state+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(state, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(state+".original", removalTombstoneName), marker); err != nil {
					t.Fatal(err)
				}
			case "commitment":
				if err := unix.Fremovexattr(custody.fd, debPreparedAttribute); err != nil {
					t.Fatal(err)
				}
			case "installation-directory":
				raw, err := apkExecutionJSON(issued)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(store, store+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(store, 0700); err != nil {
					t.Fatal(err)
				}
				replacement, err := openExistingPinnedServiceDirectory(store)
				if err != nil {
					t.Fatal(err)
				}
				defer replacement.close()
				if err := unix.Fsetxattr(replacement.fd, debPreparedAttribute, raw, unix.XATTR_CREATE); err != nil {
					t.Fatal(err)
				}
				custody = replacement
			}
			for _, create := range []bool{false, true} {
				if _, err := debPreparedMarker(custody, state, original, create); err == nil {
					t.Fatal("changed marker or origin accepted")
				}
			}
		})
	}
}

func TestDEBPreparedRetentionNeedsIndependentExactDecision(t *testing.T) {
	configuration, custom := operatorRetentionFixture(t)
	backups := t.TempDir()
	records := filepath.Join(backups, "syswarden-retired-v1/operator-configuration")
	if _, err := debPreparedRetention(configuration, records); err == nil || !strings.Contains(err.Error(), "--retain-operator-config") {
		t.Fatal("missing independent review", err)
	}
	plan, err := inspectOperatorConfigurationRetention(configuration)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := OperatorConfigurationRetentionPlanSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := applyOperatorConfigurationRetention(configuration, backups, digest, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	got, err := debPreparedRetention(configuration, records)
	if got != digest || err != nil {
		t.Fatal("current approved review missing", err)
	}
	if err := os.WriteFile(custom, []byte("[core]\nlog_level = \"info\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := debPreparedRetention(configuration, records); err == nil {
		t.Fatal("a changed configuration used an obsolete decision")
	}
}

func TestDEBPreparedMissingOrDowngradedPolicyPreservesOriginalRegistration(t *testing.T) {
	const name = "syswarden-base"
	host := t.TempDir()
	store, err := openExistingPinnedServiceDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	script := "var/lib/dpkg/info/" + name + ".prerm"
	path := filepath.Join(host, script)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	inactive := func() (bool, error) { return false, nil }
	if err := checkDebPreparationFallback(store, name, host, inactive); err != nil {
		t.Fatal("unregistered prior installation", err)
	}
	parent, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := parent.Close(); err != nil {
			t.Error(err)
		}
	})
	put := func() {
		t.Helper()
		file, err := parent.OpenFile(filepath.Base(path), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		// Reproduce the registered Debian script's public mode without executing it.
		if _, err := file.WriteString("fixture control member\n"); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(file.Chmod(0755), file.Close()); err != nil { // #nosec G302 -- [0755] Set the registered Debian script to the exact 0755 expected during file observation.
			t.Fatal(err)
		}
	}
	put()
	original, err := debFinishNamedFile(path, 0755, 1<<20)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		t.Skipf("filesystem lacks generation support: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := nativeUpdateWrite(store, "postinst.json", debInstallPhase{Objects: map[string]debInstallObject{script: {Generation: original.Generation}}}); err != nil {
		t.Fatal(err)
	}
	if err := checkDebPreparationFallback(store, name, host, inactive); err == nil {
		t.Fatal("original v2 registration routed to legacy preparation")
	}
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	put()
	if err := checkDebPreparationFallback(store, name, host, inactive); err != nil {
		t.Fatal("independent registration affected by spent receipt", err)
	}
	wire, err := apkExecutionJSON(debPreparedBarrier{})
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Fsetxattr(store.fd, debPreparedAttribute, wire, unix.XATTR_CREATE); err != nil {
		t.Fatal(err)
	}
	if err := checkDebPreparationFallback(store, name, host, func() (bool, error) { return true, nil }); err == nil {
		t.Fatal("active witnessed marker lost its dedicated guard")
	}
}

func TestDebRepairedPolicyFallback(t *testing.T) {
	for _, state := range []string{"legacy", "original", "replacement", "removed", "pending-after-removal", "committed-stage", "active-barrier", "spent-barrier", "corrupt-witness", "original-prerm-cli-missing", "original-prerm-cli-replaced", "different-prerm", "foreign-prerm", "changed-plan"} {
		t.Run(state, func(t *testing.T) {
			host := t.TempDir()
			script := []byte("signed original Debian prerm")
			var plan nativeRepairExecution
			plan.Schema = nativeRepairReceiptExecutionSchema
			plan.Source.PackageName = "syswarden-base"
			artifact := &plan.Source.Origin.Artifact
			artifact.Artifact.PackageName = plan.Source.PackageName
			artifact.Artifact.SHA256 = strings.Repeat("a", 64)
			artifact.Archive.Scripts = []nativeUpdateScript{{Name: "prerm", Size: int64(len(script)), SHA256: apkTransitionDigest(script)}}
			planBytes, err := apkExecutionJSON(plan)
			if err != nil {
				t.Fatal(err)
			}
			digest := apkTransitionDigest(planBytes)
			journal := filepath.Join(t.TempDir(), "execution-"+digest)
			if err := os.Mkdir(journal, 0700); err != nil {
				t.Fatal(err)
			}
			d, err := openExistingPinnedServiceDirectory(journal)
			if err != nil {
				t.Fatal(err)
			}
			defer d.close()
			cli := filepath.Join(host, qualificationPackageCLIPath)
			if err := os.MkdirAll(filepath.Dir(cli), 0700); err != nil {
				t.Fatal(err)
			}
			if err := writeSystemTestFileAt(host, qualificationPackageCLIPath, []byte("original"), 0750); err != nil {
				t.Fatal(err)
			}
			file, err := openDEBFinishOriginal(cli)
			if err != nil {
				t.Fatal(err)
			}
			g, err := debFinishFileGeneration(file)
			if closeErr := file.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
				t.Skipf("filesystem lacks generation support: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			raw, err := apkExecutionJSON(g)
			if err != nil {
				t.Fatal(err)
			}
			if state == "changed-plan" {
				plan.Source.PackageName = "other"
			}
			if err := nativeUpdateWrite(d, "execution-plan.json", plan); err != nil {
				t.Fatal(err)
			}
			result := nativeRepairNativeResult{ExecutionSHA256: digest}
			if state != "legacy" {
				result.Receipt = &config.DEBRepairGenerationReceipt{ArchiveSHA256: strings.Repeat("a", 64), CLIGenerationSHA256: apkTransitionDigest(raw)}
			}
			if err := nativeUpdateWrite(d, "native-result.json", result); err != nil {
				t.Fatal(err)
			}
			if state != "legacy" && state != "original" {
				if err := os.Rename(cli, cli+".original"); err != nil {
					t.Fatal(err)
				}
			}
			if state == "replacement" || state == "original-prerm-cli-replaced" {
				if err := writeSystemTestFileAt(host, qualificationPackageCLIPath, []byte("original"), 0750); err != nil {
					t.Fatal(err)
				}
			}
			switch state {
			case "original-prerm-cli-missing", "original-prerm-cli-replaced", "different-prerm", "foreign-prerm":
				name := "syswarden-base.prerm"
				if state == "foreign-prerm" {
					name = "syswarden.prerm"
				}
				if state == "different-prerm" {
					script = []byte("independent script")
				}
				path := filepath.Join(host, "var/lib/dpkg/info", name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := writeSystemTestFileAt(host, filepath.Join("var/lib/dpkg/info", name), script, 0755); err != nil {
					t.Fatal(err)
				}

			case "pending-after-removal", "committed-stage":
				if err := writeDebPreparedXattr(d.file, debPreparedAttemptAttribute, debPreparedAttempt{}); err != nil {
					t.Fatal(err)
				}
				if state == "committed-stage" {
					path := filepath.Join(host, filepath.Dir(RemovalTombstonePath), debPreparedStage)
					if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte("stage"), 0600); err != nil {
						t.Fatal(err)
					}
					if err := writeDebPreparedXattr(d.file, debPreparedAttribute, debPreparedBarrier{}); err != nil {
						t.Fatal(err)
					}
				}
			case "active-barrier", "spent-barrier":
				if err := writeDebPreparedXattr(d.file, debPreparedAttribute, debPreparedBarrier{}); err != nil {
					t.Fatal(err)
				}
			case "corrupt-witness":
				if err := unix.Fsetxattr(d.fd, debPreparedAttribute, []byte("invalid"), unix.XATTR_CREATE); err != nil {
					t.Fatal(err)
				}
			}
			err = checkDebRepairExecutionFallback(d, host, func() (bool, error) { return state == "active-barrier", nil })
			want := state == "original" || state == "pending-after-removal" || state == "committed-stage" || state == "active-barrier" || state == "corrupt-witness" || state == "original-prerm-cli-missing" || state == "original-prerm-cli-replaced" || state == "changed-plan"
			if (err != nil) != want {
				t.Fatalf("fallback error = %v, want refusal %t", err, want)
			}
		})
	}
}
