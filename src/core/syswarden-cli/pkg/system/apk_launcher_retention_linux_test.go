//go:build linux

package system

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the same protected record and shell consumer as the package. The
// source-level relocation keeps every path inside the disposable test tree.
func runAPKAliasPostremoveFixture(t *testing.T, host string) error {
	t.Helper()
	source, err := os.ReadFile("../../../../../scripts/ci/package_removal_state.sh")
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(source), "syswarden_apk_private_record_hash()")
	end := strings.Index(string(source), "syswarden_assert_retired_runtime_paths()")
	if start < 0 || end <= start {
		t.Fatal("APK postremove readback not found")
	}
	script := strings.NewReplacer("/usr", `"${SYSWARDEN_FIXTURE_ROOT}"/usr`, "/var", `"${SYSWARDEN_FIXTURE_ROOT}"/var`,
		"for directory in / ", `for directory in "${SYSWARDEN_FIXTURE_ROOT}" `,
		"0:0:", fmt.Sprintf("%d:%d:", os.Getuid(), os.Getgid())).Replace(string(source[start:end]))
	script = "syswarden_path_absent() { [ ! -e \"$1\" ] && [ ! -L \"$1\" ]; }\n" + script + "\nsyswarden_apk_postremove_aliases\n"
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-seu")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "SYSWARDEN_FIXTURE_ROOT=" + host}
	return cmd.Run()
}

func TestAPKClosedExecutionRemovalRetainsExactAdministratorLaunchers(t *testing.T) {
	f, factory := apkTerminalCompleteFixture(t)
	ctx := t.Context()
	if err := finalizeAPKTransitionWith(ctx, f.review.PlanSHA256, f.candidate.keys, f.candidate.attestInstalled, f.services, factory); err != nil {
		t.Fatal(err)
	}
	host := f.services.hostRoot
	freshAPKFixtureBarrier(t, host)
	backup := filepath.Join(host, "var/backups/syswarden-retired-v1")
	if err := os.Mkdir(backup, 0700); err != nil {
		t.Fatal(err)
	}
	if err := retireAPKLaunchersForRemovalAt(ctx, host); err != nil {
		t.Fatal(err)
	}
	attest := func() error {
		h, err := inspectAPKLauncherLifecycleRemovalAt(ctx, host)
		if err != nil {
			return err
		}
		defer func() {
			if err := h.close(); err != nil {
				t.Error(err)
			}
		}()
		if err := h.attestTerminal(); err != nil {
			return err
		}
		return h.publishNativeAliasRetention()
	}
	if err := attest(); err != nil {
		t.Fatal(err)
	}
	if err := attest(); err != nil {
		t.Fatalf("repeated native readiness: %v", err)
	}
	if err := runAPKAliasPostremoveFixture(t, host); err != nil {
		t.Fatalf("shell postremove refused the original administrator file and symlink: %v", err)
	}
	entries, err := os.ReadDir(backup)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected one private decision: %v", err)
	}
	archive, err := os.OpenRoot(backup)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := archive.Close(); err != nil {
			t.Error(err)
		}
	})
	witness := entries[0].Name()
	decision, err := archive.ReadFile(witness)
	if err != nil || !strings.HasPrefix(string(decision), apkAliasRetentionHeader+"\n"+f.review.PlanSHA256+"\n") {
		t.Fatal("decision did not bind the closed execution")
	}
	// An upgrade or activation cannot consume the later removal decision.
	if h, err := inspectAPKLauncherLifecycleAt(ctx, host, false); err == nil {
		_ = h.close()
		t.Fatal("non-removal operation admitted a later removal intent")
	}
	if err := preflightAPKLauncherActivationAt(ctx, host); err == nil {
		t.Fatal("activation admitted retired launcher custody")
	}
	// A different administrator symlink to the very same target is preserved.
	alias := filepath.Join(host, apkLauncherPaths[1])
	target, err := os.Readlink(alias)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(alias, alias+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, alias); err != nil {
		t.Fatal(err)
	}
	if err := runAPKAliasPostremoveFixture(t, host); err == nil {
		t.Fatal("postremove accepted a replacement symlink")
	}
	if err := attest(); err == nil {
		t.Fatal("pre-erase producer accepted a replacement symlink")
	}
	if actual, err := os.Readlink(alias); err != nil || actual != target {
		t.Fatal("replacement was changed")
	}
	if after, err := archive.ReadFile(witness); err != nil || string(after) != string(decision) {
		t.Fatal("a refusal changed the sealed decision")
	}
}

func TestAPKClosedExecutionRetirementRejectsConflictingProof(t *testing.T) {
	for _, kind := range []string{"receipt", "quarantine", "new-barrier"} {
		t.Run(kind, func(t *testing.T) {
			f, factory := apkTerminalCompleteFixture(t)
			ctx := t.Context()
			if err := finalizeAPKTransitionWith(ctx, f.review.PlanSHA256, f.candidate.keys, f.candidate.attestInstalled, f.services, factory); err != nil {
				t.Fatal(err)
			}
			host := f.services.hostRoot
			freshAPKFixtureBarrier(t, host)
			if err := retireAPKLaunchersForRemovalAt(ctx, host); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "receipt":
				path := filepath.Join(f.review.Directory, "launcher-retirement.json")
				if err := os.WriteFile(path, []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "quarantine":
				path := filepath.Join(f.review.Directory, "launcher-quarantine-cli.json")
				if err := os.WriteFile(path, []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "new-barrier":
				path := filepath.Join(host, strings.TrimPrefix(RemovalTombstonePath, "/"))
				if err := os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
				freshAPKFixtureBarrier(t, host)
			}
			if h, err := inspectAPKLauncherLifecycleRemovalAt(context.Background(), host); err == nil {
				_ = h.close()
				t.Fatal("contradictory native removal evidence was accepted")
			}
		})
	}
}
