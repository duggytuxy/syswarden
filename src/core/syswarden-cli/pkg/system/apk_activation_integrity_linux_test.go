//go:build linux

package system

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func apkActivationRetainedTargetsFixture(t *testing.T, relative bool) *apkExecutionTestFixture {
	t.Helper()
	f, factory := apkTerminalCompleteFixtureWithSetup(t, func(_ *authenticatedAPKCandidate, s *apkTransitionServices) {
		for i, path := range apkLauncherPaths {
			named := filepath.Join(s.hostRoot, path)
			if err := os.Remove(named); err != nil {
				t.Fatal(err)
			}
			target := apkLauncherTargets[i]
			if relative {
				target = "../../../" + strings.TrimPrefix(target, "/")
			}
			if err := os.Symlink(target, named); err != nil {
				t.Fatal(err)
			}
		}
	})
	if err := finalizeAPKTransitionWith(t.Context(), f.review.PlanSHA256, f.candidate.keys, f.candidate.attestInstalled, f.services, factory); err != nil {
		t.Fatal(err)
	}
	return f
}

func apkActivationIntegritySnapshot(t *testing.T, root string) map[string]apkTransitionHostEntry {
	t.Helper()
	result := map[string]apkTransitionHostEntry{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		identity, err := apkLauncherIdentity(info)
		if err != nil {
			return err
		}
		value := apkTransitionHostEntry{Path: relative, Identity: identity}
		switch {
		case info.Mode().IsRegular():
			value.Content, err = os.ReadFile(path) // #nosec G122 G304 -- complete private test host observation This serial read-only inventory observes the test-owned tree after mutation has stopped; no concurrent writer exists during the observation.
		case info.Mode()&os.ModeSymlink != 0:
			value.LinkTarget, err = os.Readlink(path)
		}
		if err != nil {
			return err
		}
		result[relative] = value
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestAPKActivationIntegrityAdmitsExactClosedTargetsButRemovalStillRefuses(t *testing.T) {
	for _, relative := range []bool{false, true} {
		t.Run(map[bool]string{false: "absolute", true: "relative"}[relative], func(t *testing.T) {
			f := apkActivationRetainedTargetsFixture(t, relative)
			before := apkActivationIntegritySnapshot(t, f.services.hostRoot)
			if err := preflightAPKConfigurationActivationAt(t.Context(), f.services.hostRoot); err != nil {
				t.Fatal("closed exact retained targets blocked activation integrity", err)
			}
			for _, operation := range []func() error{
				func() error { return preflightAPKLauncherRemovalAt(t.Context(), f.services.hostRoot) },
				func() error { return retireAPKLaunchersForRemovalAt(t.Context(), f.services.hostRoot) },
			} {
				if err := operation(); err == nil || !strings.Contains(err.Error(), "does not resolve retained launcher behavior for removal") {
					t.Fatal("activation inspection weakened actual removal dependency refusal", err)
				}
			}
			if after := apkActivationIntegritySnapshot(t, f.services.hostRoot); !reflect.DeepEqual(before, after) {
				t.Fatal("read-only activation or refused removal changed host custody")
			}
		})
	}
}

func TestAPKActivationIntegrityRefusesAliasTargetParentReceiptAndDebtDrift(t *testing.T) {
	for _, kind := range []string{"alias-content", "alias-same-target-replacement", "target-content", "target-same-byte-replacement", "target-symlink", "target-hardlink", "target-parent-mode", "target-parent-symlink", "launcher-receipt", "target-observation", "current-reference", "missing-closure", "foreign-closure", "terminal-pending", "lifecycle-pending", "dispatcher", "commit-gate", "gate-quarantine", "launcher-retirement"} {
		t.Run(kind, func(t *testing.T) {
			f := apkActivationRetainedTargetsFixture(t, false)
			host := f.services.hostRoot
			alias := filepath.Join(host, apkLauncherPaths[0])
			target := filepath.Join(host, strings.TrimPrefix(apkLauncherTargets[0], "/"))
			parent := filepath.Dir(target)
			write := func(path string, raw []byte, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(path, raw, mode); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal(err)
				}
			}
			switch kind {
			case "alias-content", "alias-same-target-replacement":
				if err := os.Remove(alias); err != nil {
					t.Fatal(err)
				}
				if kind == "alias-content" {
					write(alias, []byte("administrator change\n"), 0600)
				} else if err := os.Symlink(apkLauncherTargets[0], alias); err != nil {
					t.Fatal(err)
				}
			case "target-content":
				write(target, []byte("foreign executable bytes\n"), 0750)
			case "target-same-byte-replacement":
				raw, err := os.ReadFile(target) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				write(target+".next", raw, 0750)
				if err := os.Rename(target+".next", target); err != nil {
					t.Fatal(err)
				}
			case "target-symlink":
				if err := os.Rename(target, target+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Base(target)+".original", target); err != nil {
					t.Fatal(err)
				}
			case "target-hardlink":
				if err := os.Link(target, target+".shared"); err != nil {
					t.Fatal(err)
				}
			case "target-parent-mode":
				if err := os.Chmod(parent, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "target-parent-symlink":
				if err := os.Rename(parent, parent+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Base(parent)+".original", parent); err != nil {
					t.Fatal(err)
				}
			case "launcher-receipt":
				write(filepath.Join(f.review.Directory, "launcher-custody.json"), []byte("{}\n"), 0600)
			case "target-observation":
				write(filepath.Join(f.review.Directory, "launcher-target-observation.json"), []byte("{}\n"), 0600)
			case "current-reference":
				write(filepath.Join(host, apkLauncherLifecycleRoot, "current.json"), []byte("{}\n"), 0600)
			case "missing-closure":
				if err := os.Remove(filepath.Join(f.review.Directory, "terminal-closed.json")); err != nil {
					t.Fatal(err)
				}
			case "foreign-closure":
				write(filepath.Join(f.review.Directory, "terminal-closed.json"), []byte("{}\n"), 0600)
			case "terminal-pending":
				write(filepath.Join(f.review.Directory, "terminal-closed.pending"), []byte("retained publication debt\n"), 0600)
			case "lifecycle-pending":
				write(filepath.Join(host, apkLauncherLifecycleRoot, "pending.json"), []byte("{}\n"), 0600)
			case "dispatcher":
				write(filepath.Join(f.services.root, "active-hook"), []byte("retained dispatcher\n"), 0700)
			case "commit-gate":
				write(filepath.Join(host, apkTransitionGateDirectory, apkTransitionGateName), []byte("retained gate\n"), 0755)
			case "gate-quarantine":
				write(filepath.Join(host, apkTransitionGateDirectory, ".syswarden-apk-retired-"+strings.Repeat("a", 32)), []byte("retained quarantine\n"), 0600)
			case "launcher-retirement":
				write(filepath.Join(f.review.Directory, "launcher-retirement.json"), []byte("{}\n"), 0600)
			}
			before := apkActivationIntegritySnapshot(t, host)
			if err := preflightAPKConfigurationActivationAt(t.Context(), host); err == nil {
				t.Fatal("drift or unresolved debt authorized activation integrity", kind)
			}
			if after := apkActivationIntegritySnapshot(t, host); !reflect.DeepEqual(before, after) {
				t.Fatal("refusal changed retained evidence", kind)
			}
		})
	}
}

func TestAPKActivationTargetCustodyRechecksHeldPairWithoutUpgradeAuthority(t *testing.T) {
	for _, kind := range []string{"exact", "alias", "first-target", "parent", "receipt"} {
		t.Run(kind, func(t *testing.T) {
			f := apkActivationRetainedTargetsFixture(t, false)
			s, err := openAPKLauncherLifecycleStore(t.Context(), f.services.hostRoot, false)
			if err != nil {
				t.Fatal(err)
			}
			h, err := inspectAPKLauncherLifecycleEvidenceStore(s, false, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := h.close(); err != nil {
					t.Error(err)
				}
			}()
			targets, err := holdAPKActivationTargets(h.execution)
			if err != nil || targets == nil {
				t.Fatal("read-only target custody unavailable", err)
			}
			defer func() {
				if err := targets.Close(); err != nil {
					t.Error(err)
				}
			}()
			if h.execution.targetAuthority != nil {
				t.Fatal("activation inspection reconstructed upgrade capability")
			}
			switch kind {
			case "alias":
				alias := filepath.Join(f.services.hostRoot, apkLauncherPaths[0])
				if err := os.Remove(alias); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(apkLauncherTargets[0], alias); err != nil {
					t.Fatal(err)
				}
			case "first-target":
				target := filepath.Join(f.services.hostRoot, strings.TrimPrefix(apkLauncherTargets[0], "/"))
				if err := os.WriteFile(target, []byte("changed after pair capture\n"), 0750); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "parent":
				if err := os.Chmod(filepath.Join(f.services.hostRoot, "opt/syswarden/bin"), 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "receipt":
				if err := os.WriteFile(filepath.Join(f.review.Directory, "launcher-target-observation.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err = targets.Revalidate()
			if (err == nil) != (kind == "exact") {
				t.Fatal("incorrect held target revalidation", kind, err)
			}
			if h.execution.targetAuthority != nil {
				t.Fatal("revalidation reconstructed upgrade capability")
			}
		})
	}
}

func TestAPKActivationIntegrityAllowsPriorUnrelatedParentMembership(t *testing.T) {
	for _, parent := range apkLauncherTargetParents {
		t.Run(strings.ReplaceAll(parent, "/", "-"), func(t *testing.T) {
			f := apkActivationRetainedTargetsFixture(t, false)
			path := filepath.Join(f.services.hostRoot, parent, "unrelated-administrator-entry")
			if err := os.WriteFile(path, []byte("independent administrator content\n"), 0600); err != nil {
				t.Fatal(err)
			}
			before := apkActivationIntegritySnapshot(t, f.services.hostRoot)
			if err := preflightAPKConfigurationActivationAt(t.Context(), f.services.hostRoot); err != nil {
				t.Fatal("unrelated prior parent membership blocked exact candidate activation", err)
			}
			if after := apkActivationIntegritySnapshot(t, f.services.hostRoot); !reflect.DeepEqual(before, after) {
				t.Fatal("activation inspection changed unrelated parent membership")
			}
		})
	}
}

func TestAPKActivationIntegrityFinalSweepRefusesLateRetainedReadMutation(t *testing.T) {
	for _, phase := range []string{"target-revalidation", "final-lifecycle"} {
		for _, mutation := range []string{"exact", "first-target-content", "first-target-replacement", "parent-membership"} {
			t.Run(phase+"/"+mutation, func(t *testing.T) {
				f := apkActivationRetainedTargetsFixture(t, false)
				s, err := openAPKLauncherLifecycleStore(t.Context(), f.services.hostRoot, false)
				if err != nil {
					t.Fatal(err)
				}
				h, err := inspectAPKLauncherLifecycleEvidenceStore(s, false, nil, false)
				if err != nil {
					_ = s.close()
					t.Fatal(err)
				}
				defer func() {
					if err := h.close(); err != nil {
						t.Error(err)
					}
				}()
				targets, err := holdAPKActivationTargets(h.execution)
				if err != nil || targets == nil {
					t.Fatal("read-only target custody unavailable", err)
				}
				defer func() {
					if err := targets.Close(); err != nil {
						t.Error(err)
					}
				}()
				reads, trigger, fired := 0, 2, false
				if phase == "final-lifecycle" {
					trigger = 1
				}
				h.execution.fault = func(point string) error {
					if point != "after-read-launcher-original-tui.bin" {
						return nil
					}
					reads++
					if reads != trigger {
						return nil
					}
					// This exact late evidence read follows both actual candidate
					// hashes. The mutation cannot be caught by an earlier hash.
					fired = true
					path := filepath.Join(f.services.hostRoot, strings.TrimPrefix(apkLauncherTargets[0], "/"))
					switch mutation {
					case "first-target-content":
						return os.WriteFile(path, []byte("late candidate mutation\n"), 0750) // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					case "first-target-replacement":
						raw, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
						if err != nil {
							return err
						}
						if err := os.WriteFile(path+".next", raw, 0750); err != nil { // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
							return err
						}
						return os.Rename(path+".next", path)
					case "parent-membership":
						return os.WriteFile(filepath.Join(f.services.hostRoot, "opt", "late-unrelated-entry"), []byte("changed while held\n"), 0600)
					}
					return nil
				}
				if phase == "target-revalidation" {
					err = targets.Revalidate()
				} else {
					err = revalidateAPKActivationIntegrity(h, targets)
				}
				if !fired || reads != trigger {
					t.Fatalf("late evidence seam did not execute exactly: fired=%v reads=%d trigger=%d", fired, reads, trigger)
				}
				if (err == nil) != (mutation == "exact") {
					t.Fatal("incorrect final live-target or parent sweep", err)
				}
				if err != nil && !strings.Contains(err.Error(), "APK activation target") {
					t.Fatal("late mutation refused before the intended final sweep", err)
				}
				if h.execution.targetAuthority != nil {
					t.Fatal("final sweep reconstructed upgrade capability")
				}
			})
		}
	}
}
