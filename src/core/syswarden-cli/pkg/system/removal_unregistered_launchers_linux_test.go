//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func unregisteredLauncherFixture(t *testing.T, links bool) (string, *os.Root, map[string]string) {
	t.Helper()
	host, root, expected := standalonePayloadFixture(t)
	for _, name := range []string{"opt", "usr", "usr/local", "usr/local/bin", "lib", "lib/apk", "lib/apk/db", "etc", "var", "var/lib", "var/backups"} {
		if err := root.Mkdir(name, 0750); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.Rename("syswarden", "opt/syswarden"); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"lib/apk/db/lock": "", "lib/apk/db/installed": "P:base\nV:1.0-r0\nA:x86_64\n\n", "etc/alpine-release": "3.22.0\n",
	} {
		if err := root.WriteFile(name, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if links {
		for index, name := range apkLauncherPaths {
			if err := root.Symlink(apkLauncherTargets[index], name); err != nil {
				t.Fatal(err)
			}
		}
	}
	return host, root, expected
}

func TestUnregisteredLauncherObservationIsReadOnlyAndHoldsNativeExclusion(t *testing.T) {
	for _, links := range []bool{false, true} {
		t.Run(map[bool]string{false: "absent", true: "exact-links"}[links], func(t *testing.T) {
			host, root, expected := unregisteredLauncherFixture(t, links)
			before, err := captureAPKLauncherCustodyAt(t.Context(), host)
			if err != nil {
				t.Fatal(err)
			}
			database, err := root.ReadFile("lib/apk/db/installed")
			if err != nil {
				t.Fatal(err)
			}
			o, err := openUnregisteredLauncherObservation(t.Context(), host, expected)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := openAPKDatabaseLock(t.Context(), host, nil, true); err == nil {
				t.Fatal("observation did not retain native exclusion")
			}
			if o.plan.Schema != unregisteredLauncherSchema || len(o.plan.Parents) != 8 || len(o.plan.Payload) != 6 || o.plan.DatabaseSHA256 != apkTransitionDigest(database) {
				t.Fatal("incomplete bounded observation")
			}
			for name, digest := range expected {
				if o.plan.Payload[name].ContentSHA256 != digest {
					t.Fatal("payload digest differs from compiled binding")
				}
			}
			// The caller cannot change the stored source bindings after admission.
			expected["bin/syswarden-core"] = strings.Repeat("e", 64)
			if err := o.Revalidate(); err != nil {
				t.Fatal(err)
			}
			if err := o.Close(); err != nil {
				t.Fatal(err)
			}
			if o.Revalidate() == nil || o.Close() != nil {
				t.Fatal("closed observation remained live or could not close idempotently")
			}
			lock, err := openAPKDatabaseLock(t.Context(), host, nil, true)
			if err != nil {
				t.Fatal("observation leaked native exclusion", err)
			}
			if err := lock.Close(); err != nil {
				t.Fatal(err)
			}
			after, err := captureAPKLauncherCustodyAt(t.Context(), host)
			beforeRaw, _ := apkLauncherCanonical(before)
			afterRaw, _ := apkLauncherCanonical(after)
			if err != nil || !bytes.Equal(beforeRaw, afterRaw) {
				t.Fatal("inspection mutated launcher inventory", err)
			}
			current, err := root.ReadFile("lib/apk/db/installed")
			if err != nil || !bytes.Equal(database, current) {
				t.Fatal("inspection changed native registration", err)
			}
			entries, err := os.ReadDir(filepath.Join(host, "var/backups"))
			if err != nil || len(entries) != 0 {
				t.Fatal("inspection created retirement authority", err)
			}
		})
	}
}

func TestUnregisteredLauncherObservationRefusesAmbiguousOriginAndDrift(t *testing.T) {
	mutations := []string{"native-compatibility", "native-base", "foreign-payload", "foreign-alias", "native-history", "transition-history", "dpkg", "rpm", "other-link", "regular-alias", "hardlink-alias", "payload-change", "payload-hardlink", "payload-extra", "writable-parent", "parent-swap", "database-change", "unsafe-marker", "cancel"}
	for _, phase := range []string{"admission", "revalidation"} {
		for _, mutation := range mutations {
			t.Run(phase+"/"+mutation, func(t *testing.T) {
				host, root, expected := unregisteredLauncherFixture(t, true)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var o *unregisteredLauncherObservation
				var err error
				if phase == "revalidation" {
					o, err = openUnregisteredLauncherObservation(ctx, host, expected)
					if err != nil {
						t.Fatal(err)
					}
					defer o.Close()
				}
				switch mutation {
				case "native-compatibility", "native-base":
					name := compatibilityNativePackageName
					if mutation == "native-base" {
						name = baseNativePackageName
					}
					err = root.WriteFile("lib/apk/db/installed", []byte("P:"+name+"\nV:5.00.0-r0\nA:x86_64\n\n"), 0600)
				case "foreign-payload", "foreign-alias":
					record := "F:opt/syswarden\nR:signatures.json\n"
					if mutation == "foreign-alias" {
						record = "F:usr/local/bin\nR:syswarden\n"
					}
					err = root.WriteFile("lib/apk/db/installed", []byte("P:administrator\nV:1.0-r0\nA:x86_64\n"+record+"\n"), 0600)
				case "native-history":
					err = root.Mkdir("var/backups/syswarden-apk-launchers-v1", 0700)
				case "transition-history":
					err = root.Mkdir("var/backups/syswarden-apk-transitions-v1", 0700)
				case "dpkg":
					err = root.Mkdir("var/lib/dpkg", 0700)
				case "rpm":
					err = root.Mkdir("var/lib/rpm", 0700)
				case "other-link", "regular-alias":
					err = root.Remove(apkLauncherPaths[0])
					if err == nil && mutation == "other-link" {
						err = root.Symlink("/usr/local/bin/administrator", apkLauncherPaths[0])
					} else if err == nil {
						err = root.WriteFile(apkLauncherPaths[0], []byte("administrator command\n"), 0700) // #nosec G306 -- [0700] Substitute an owner-executable administrator command for the expected launcher link.
					}
				case "hardlink-alias":
					err = root.Link(apkLauncherPaths[0], "usr/local/bin/administrator")
				case "payload-change":
					err = root.WriteFile("opt/syswarden/bin/syswarden-core", []byte("operator replacement\n"), 0600)
				case "payload-hardlink":
					err = root.Link("opt/syswarden/bin/syswarden-core", "operator-copy")
				case "payload-extra":
					err = root.WriteFile("opt/syswarden/operator.conf", []byte("keep\n"), 0600)
				case "writable-parent":
					err = root.Chmod("usr/local/bin", 0770) // #nosec G302 -- [0770] Grant group writes to the launcher parent to test refusal of unsafe ancestry.
				case "parent-swap":
					err = root.Rename("usr/local/bin", "usr/local/original-bin")
					if err == nil {
						err = root.Symlink("original-bin", "usr/local/bin")
					}
				case "database-change":
					err = root.WriteFile("lib/apk/db/installed", []byte("malformed database\n"), 0600)
				case "unsafe-marker":
					err = root.Chmod("etc/alpine-release", 0666) // #nosec G302 -- [0666] Make the Alpine marker world-writable to test rejection during launcher observation.
				case "cancel":
					cancel()
				}
				if err != nil {
					t.Fatal(err)
				}
				if phase == "admission" {
					o, err = openUnregisteredLauncherObservation(ctx, host, expected)
					if o != nil {
						defer o.Close()
					}
				} else {
					err = o.Revalidate()
				}
				if err == nil {
					t.Fatal("ambiguous origin or drift authorized launcher recovery")
				}
				if mutation == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation was lost", err)
				}
			})
		}
	}
}

func TestUnregisteredLauncherRetentionRequiresReviewAndPreservesOriginals(t *testing.T) {
	for _, scenario := range []string{"complete", "wrong-review", "prepare-failure", "guard-failure", "interrupted-move", "source-race", "occupied-restore", "post-retirement-drift", "unrelated-native-update", "registered-after-retirement"} {
		t.Run(scenario, func(t *testing.T) {
			host, root, expected := unregisteredLauncherFixture(t, true)
			o, err := openUnregisteredLauncherObservation(t.Context(), host, expected)
			if err != nil {
				t.Fatal(err)
			}
			original := o.plan
			wire, err := apkExecutionJSON(original)
			if err != nil {
				t.Fatal(err)
			}
			if err := o.Close(); err != nil {
				t.Fatal(err)
			}
			digest := apkTransitionDigest(wire)
			approved := digest
			prepareCalls, guardCalls, moves := 0, 0, 0
			injected := errors.New("inert interruption")
			prepare := func() error {
				prepareCalls++
				if scenario == "prepare-failure" {
					return injected
				}
				return nil
			}
			guard := func() error {
				guardCalls++
				if scenario == "guard-failure" {
					return injected
				}
				return nil
			}
			rename := func(oldfd int, old string, newfd int, new string, flags uint) error {
				moves++
				if scenario == "interrupted-move" && moves == 2 {
					return injected
				}
				if (scenario == "source-race" || scenario == "occupied-restore") && moves == 1 {
					if err := root.Remove(apkLauncherPaths[0]); err != nil {
						return err
					}
					if err := root.Symlink("/administrator-command", apkLauncherPaths[0]); err != nil {
						return err
					}
				}
				err := unix.Renameat2(oldfd, old, newfd, new, flags)
				if err == nil && scenario == "occupied-restore" && moves == 1 {
					err = root.Symlink("/new-administrator-command", apkLauncherPaths[0])
				}
				return err
			}
			if scenario == "wrong-review" {
				approved = strings.Repeat("b", 64)
			}
			receipt, err := applyUnregisteredLauncherRetention(t.Context(), host, approved, expected, prepare, guard, rename)
			wantSuccess := scenario == "complete" || scenario == "post-retirement-drift" || scenario == "unrelated-native-update" || scenario == "registered-after-retirement"
			if (err == nil) != wantSuccess {
				t.Fatal("unexpected retention outcome", err)
			}
			if scenario == "wrong-review" && (prepareCalls != 0 || guardCalls != 0 || moves != 0) {
				t.Fatal("wrong review reached effects")
			}
			if scenario == "interrupted-move" {
				observation, inspectErr := openUnregisteredLauncherObservation(t.Context(), host, expected)
				if inspectErr != nil {
					t.Fatal(inspectErr)
				}
				freshDigest, inspectErr := UnregisteredLauncherRetirementPlanSHA256(observation.plan)
				if inspectErr != nil {
					t.Fatal(inspectErr)
				}
				resumedPlan, inspectErr := inspectOriginalUnregisteredLauncherPlan(observation)
				if inspectErr != nil {
					t.Fatal(inspectErr)
				}
				resumedDigest, inspectErr := UnregisteredLauncherRetirementPlanSHA256(resumedPlan)
				if inspectErr != nil || resumedDigest != digest || freshDigest == digest {
					t.Fatal("inspection did not preserve original partial review", inspectErr)
				}
				if err := observation.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := applyUnregisteredLauncherRetention(t.Context(), host, freshDigest, expected, prepare, guard, unix.Renameat2); err == nil {
					t.Fatal("partial recovery minted replacement authority")
				}
				if attestUnregisteredLauncherRetirementAt(t.Context(), host, expected) == nil {
					t.Fatal("partial retention authorized removal")
				}
				receipt, err = applyUnregisteredLauncherRetention(t.Context(), host, digest, expected, prepare, guard, unix.Renameat2)
				if err != nil {
					t.Fatal("exact partial retention did not resume", err)
				}
				wantSuccess = true
			}
			if scenario == "source-race" {
				link, err := root.Readlink(apkLauncherPaths[0])
				if err != nil || link != "/administrator-command" {
					t.Fatal("raced administrator alias was not restored", err)
				}
			}
			if scenario == "occupied-restore" {
				link, err := root.Readlink(apkLauncherPaths[0])
				if err != nil || link != "/new-administrator-command" {
					t.Fatal("new administrator alias was overwritten", err)
				}
				retained, err := root.Readlink(unregisteredLauncherRoot + "/" + digest + "/alias-0")
				if err != nil || retained != "/administrator-command" {
					t.Fatal("raced original was not retained privately", err)
				}
			}
			if !wantSuccess {
				if attestUnregisteredLauncherRetirementAt(t.Context(), host, expected) == nil {
					t.Fatal("failed retention authorized removal")
				}
				return
			}
			for index, entry := range original.Aliases {
				if !sameMovedUnregisteredAlias(apkLauncherEntryEvidence(entry), receipt.Aliases[index]) {
					t.Fatal("retention replaced an original inode")
				}
				if _, err := root.Lstat(entry.Path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("retired alias remains active", err)
				}
			}
			switch scenario {
			case "post-retirement-drift":
				err = root.Symlink("/administrator-command", apkLauncherPaths[0])
			case "unrelated-native-update":
				err = root.WriteFile("lib/apk/db/installed", []byte("P:base\nV:1.1-r0\nA:x86_64\n\n"), 0600)
			case "registered-after-retirement":
				err = root.WriteFile("lib/apk/db/installed", []byte("P:syswarden\nV:5.00.0-r0\nA:x86_64\n\n"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			err = attestUnregisteredLauncherRetirementAt(t.Context(), host, expected)
			if (err == nil) != (scenario != "post-retirement-drift" && scenario != "registered-after-retirement") {
				t.Fatal("retirement authority failed independent revalidation", err)
			}
		})
	}
}

func TestUnregisteredLauncherTerminalRequiresAllOriginalEvidence(t *testing.T) {
	for _, mutation := range []string{"plan", "terminal", "pointer", "alias-replacement", "extra-file", "private-mode", "native-history", "transition-history", "payload-change", "cancel"} {
		t.Run(mutation, func(t *testing.T) {
			host, root, expected := unregisteredLauncherFixture(t, true)
			o, err := openUnregisteredLauncherObservation(t.Context(), host, expected)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := UnregisteredLauncherRetirementPlanSHA256(o.plan)
			if err != nil {
				t.Fatal(err)
			}
			if err := o.Close(); err != nil {
				t.Fatal(err)
			}
			noop := func() error { return nil }
			if _, err := applyUnregisteredLauncherRetention(t.Context(), host, digest, expected, noop, noop, unix.Renameat2); err != nil {
				t.Fatal(err)
			}
			path := unregisteredLauncherRoot + "/" + digest
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mutation {
			case "plan", "terminal":
				err = root.WriteFile(path+"/"+mutation+".json", []byte("{}\n"), 0600)
			case "pointer":
				err = root.WriteFile(unregisteredLauncherRoot+"/current", []byte(strings.Repeat("a", 64)+"\n"), 0600)
			case "alias-replacement":
				// Keep the original inode alive so the filesystem cannot recycle it.
				err = root.Rename(path+"/alias-0", "original-retained-alias")
				if err == nil {
					err = root.Symlink(apkLauncherTargets[0], path+"/alias-0")
				}
			case "extra-file":
				err = root.WriteFile(path+"/operator-file", []byte("preserve\n"), 0600)
			case "private-mode":
				err = root.Chmod(path, 0755) // #nosec G302 -- [0755] Expose the private launcher evidence directory to test terminal verification refusal.
			case "native-history":
				err = root.Mkdir("var/backups/syswarden-apk-launchers-v1", 0700)
			case "transition-history":
				err = root.Mkdir("var/backups/syswarden-apk-transitions-v1", 0700)
			case "payload-change":
				err = root.WriteFile("opt/syswarden/bin/syswarden-core", []byte("changed\n"), 0600)
			case "cancel":
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := attestUnregisteredLauncherRetirementAt(ctx, host, expected); err == nil {
				t.Fatal("changed or missing evidence authorized removal")
			}
			if mutation == "native-history" {
				present, err := attestReviewedUnregisteredLaunchersIfPresent(ctx, host, func() (map[string]string, error) { t.Fatal("native history bypassed"); return expected, nil })
				if present || err != nil {
					t.Fatal("native history did not retain priority", err)
				}
			}
		})
	}
}

func TestUnregisteredLauncherRetentionCannotSealAfterFailedFinalGuard(t *testing.T) {
	host, root, expected := unregisteredLauncherFixture(t, true)
	o, err := openUnregisteredLauncherObservation(t.Context(), host, expected)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := UnregisteredLauncherRetirementPlanSHA256(o.plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	calls := 0
	injected := errors.New("runtime resumed before terminal publication")
	guard := func() error {
		calls++
		if calls == 3 {
			return injected
		}
		return nil
	}
	noop := func() error { return nil }
	if _, err := applyUnregisteredLauncherRetention(t.Context(), host, digest, expected, noop, guard, unix.Renameat2); !errors.Is(err, injected) {
		t.Fatal(err)
	}
	for _, name := range []string{unregisteredLauncherRoot + "/current", unregisteredLauncherRoot + "/" + digest + "/terminal.json"} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed guard published terminal authority", name, err)
		}
	}
	if _, err := applyUnregisteredLauncherRetention(t.Context(), host, digest, expected, noop, noop, unix.Renameat2); err != nil {
		t.Fatal("retained originals could not resume", err)
	}
	prepare := func() error { t.Fatal("completed retry stopped a newly started runtime"); return nil }
	if _, err := applyUnregisteredLauncherRetention(t.Context(), host, digest, expected, prepare, func() error { return injected }, unix.Renameat2); !errors.Is(err, injected) {
		t.Fatal(err)
	}
	if _, err := applyUnregisteredLauncherRetention(t.Context(), host, digest, expected, prepare, noop, unix.Renameat2); err != nil {
		t.Fatal("completed read-only retry failed", err)
	}
}

func TestUnregisteredLauncherRetirementFollowsOnlyOriginalRetainedPayload(t *testing.T) {
	for _, mutation := range []string{"none", "leaf-change", "original-root-reappears", "copied-leaf"} {
		t.Run(mutation, func(t *testing.T) {
			host, root, expected := unregisteredLauncherFixture(t, true)
			o, err := openUnregisteredLauncherObservation(t.Context(), host, expected)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := UnregisteredLauncherRetirementPlanSHA256(o.plan)
			if err != nil {
				t.Fatal(err)
			}
			if err := o.Close(); err != nil {
				t.Fatal(err)
			}
			noop := func() error { return nil }
			if _, err := applyUnregisteredLauncherRetention(t.Context(), host, digest, expected, noop, noop, unix.Renameat2); err != nil {
				t.Fatal(err)
			}
			inspect := func(d *pinnedServiceDirectory) (retainedDirectorySnapshot, error) {
				return inspectStandalonePayload(d, expected)
			}
			backup, err := retireAttestedDirectory(filepath.Join(host, "opt"), "syswarden", filepath.Join(host, "var/backups"), "standalone-payload", noop, inspect, unix.Renameat2)
			if err != nil {
				t.Fatal(err)
			}
			relative, err := filepath.Rel(host, backup)
			if err != nil {
				t.Fatal(err)
			}
			switch mutation {
			case "leaf-change":
				err = root.WriteFile(relative+"/bin/syswarden-core", []byte("changed\n"), 0600)
			case "original-root-reappears":
				err = root.Mkdir("opt/syswarden", 0750)
			case "copied-leaf":
				var raw []byte
				raw, err = root.ReadFile(relative + "/bin/syswarden-core")
				if err == nil {
					err = root.Rename(relative+"/bin/syswarden-core", "original-core")
				}
				if err == nil {
					err = root.WriteFile(relative+"/bin/syswarden-core", raw, 0750) // #nosec G306 -- [0750] Recreate the retained core with matching bytes and 0750 mode to isolate a copied inode.
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			err = attestUnregisteredLauncherRetirementAt(t.Context(), host, expected)
			if (err == nil) != (mutation == "none") {
				t.Fatal("retained payload authority differs", err)
			}
		})
	}
}
