//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func apkRunlevelRestoreFixture(t *testing.T, loseDefinitions bool) *apkHostRestoreFixture {
	t.Helper()
	host, record, snapshot, _, original := apkDormantServicesFixture(t, "syswarden-base")
	saved, err := readAPKRemovalOriginalSnapshot(snapshot, record.Plan.SnapshotSHA256, record.Plan.Original)
	if err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{"etc/apk", "lib/apk/db"} {
		if err := mkdirAllSystemTestAt(host, directory, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for name, raw := range map[string][]byte{"etc/apk/world": saved.World, "lib/apk/db/installed": saved.Database, "lib/apk/db/lock": nil} {
		if err := os.WriteFile(filepath.Join(host, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(host, apkTransitionGateDirectory), 0700); err != nil {
		t.Fatal(err)
	}
	gatePath := apkTransitionGateDirectory + "/" + apkRemovalGateName
	if err := writeSystemTestFileAt(host, gatePath, []byte("#!/bin/sh\n# Inert original runlevel recovery gate.\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := chmodSystemTestPathAt(host, gatePath, 0755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := readAPKNativeHook(root, gatePath)
	if err = errors.Join(err, root.Close()); err != nil {
		t.Fatal(err)
	}
	hooks, err := captureAPKRemovalHooks(t.Context(), host, &gate)
	if err != nil {
		t.Fatal(err)
	}
	record.Plan.Gate, record.Plan.Hooks = gate, *hooks
	proposal, err := captureAPKDatabaseLock(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	record.Plan.Lock = *proposal
	// Native ancestry and gate setup must precede original runtime custody.
	record.OriginalPayload, err = captureAPKOriginalPayloadProposalAt(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	payloadRaw, err := apkExecutionJSON(record.OriginalPayload)
	if err != nil {
		t.Fatal(err)
	}
	record.OriginalPayloadSHA256 = apkTransitionDigest(payloadRaw)
	evidence, err := captureAPKRemovalHostAttributes(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := apkExecutionJSON(evidence)
	if err != nil {
		t.Fatal(err)
	}
	record.OriginalHostSHA256 = apkTransitionDigest(raw)
	witness, record := apkDormantServicesCapture(t, host, record, evidence)
	raw, err = apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := createAPKRemovalKeeperJournalWithDormantServices(t.Context(), host, filepath.Join(host, "var/backups/syswarden-apk-removals-v1", apkTransitionDigest(raw)), record, snapshot, evidence, &original, witness, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	f := &apkHostRestoreFixture{host: host, journal: journal, original: original, files: map[string][]byte{}}
	lock, err := openAPKDatabaseLock(t.Context(), host, proposal, true)
	if err != nil {
		_ = journal.Close()
		t.Fatal(err)
	}
	digest, err := apkRemovalBarrierPlanDigest(record.Plan)
	if err != nil {
		t.Fatal(err)
	}
	f.lease = &apkRemovalKeeperRecoveryLease{lock: lock, Observation: apkRemovalKeeperRecoveryObservation{digest, 4, record.Plan.Original.BootID, apkTransitionDigest(saved.World), apkTransitionDigest(saved.Database)}}
	t.Cleanup(func() { _ = f.journal.Close(); _ = f.lease.Close() })
	for _, service := range []string{"syswarden-core", "syswarden-firewall"} {
		if err := os.Remove(filepath.Join(host, "etc/runlevels/default", service)); err != nil {
			t.Fatal(err)
		}
		if loseDefinitions {
			if err := os.Remove(filepath.Join(host, "etc/init.d", service)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return f
}

func apkOpenRunlevelRestorer(t *testing.T, f *apkHostRestoreFixture, guard func(context.Context) error) *apkRemovalHostRestorer {
	t.Helper()
	if guard == nil {
		guard = func(context.Context) error { return nil }
	}
	r, err := openAPKRemovalHostRestorerWithServiceScope(t.Context(), f.journal, f.host, f.lease, f.original.keys, func(context.Context) error { return nil }, guard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestAPKRemovalRunlevelRestorationUsesExplicitOriginalBootMembership(t *testing.T) {
	for _, loseDefinitions := range []bool{false, true} {
		t.Run(map[bool]string{false: "links-only", true: "definitions-first"}[loseDefinitions], func(t *testing.T) {
			f := apkRunlevelRestoreFixture(t, loseDefinitions)
			original, err := os.ReadFile(filepath.Join(f.journal.path, "original.json"))
			if err != nil {
				t.Fatal(err)
			}
			r := apkOpenRunlevelRestorer(t, f, nil)
			if r.plan.Schema != "syswarden-apk-missing-host-restoration/v4" || !reflect.DeepEqual(r.plan.RunlevelLinks, []string{"etc/runlevels/default/syswarden-core", "etc/runlevels/default/syswarden-firewall"}) || r.plan.ServiceEffects == nil || *r.plan.ServiceEffects != (apkRemovalRunlevelEffects{RestoresBootMembership: true}) {
				t.Fatal("runlevel effects are not separately reviewed", r.plan)
			}
			var published []string
			r.publish = func(a int, b string, c int, d string, flags uint) error {
				for _, name := range r.operations() {
					if b == r.stageName(name) {
						published = append(published, name)
					}
				}
				return unix.Renameat2(a, b, c, d, flags)
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(published[len(published)-2:], r.plan.RunlevelLinks) {
				t.Fatal("runlevel links published before retained definitions", published)
			}
			apkAssertRestoredDirectoryTree(t, f, r)
			for _, service := range []string{"syswarden-core", "syswarden-firewall", "administrator-service"} {
				target, err := os.Readlink(filepath.Join(f.host, "etc/runlevels/default", service))
				if err != nil || target != "../../init.d/"+service {
					t.Fatal("original or administrator runlevel target changed", err)
				}
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err != nil {
				t.Fatal("exact completed receipts could not be reobserved", err)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.journal.Close(); err != nil {
				t.Fatal(err)
			}
			review, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), f.host, f.journal.digest, f.original.keys)
			if err != nil || review == nil || !review.RecoveryRequired || review.MutationAuthorized || review.RuntimeRulesRetained {
				t.Fatal("runlevel restoration invented terminal runtime recovery", review, err)
			}
			after, err := os.ReadFile(filepath.Join(f.journal.path, "original.json"))
			if err != nil || !bytes.Equal(original, after) {
				t.Fatal("runlevel restoration rewrote original evidence", err)
			}
		})
	}
}

func TestAPKRemovalRunlevelRestorationRequiresOptInAndProspectiveWitness(t *testing.T) {
	f := apkRunlevelRestoreFixture(t, false)
	if r, err := openAPKRemovalHostRestorer(t.Context(), f.journal, f.host, f.lease, f.original.keys, func(context.Context) error { return nil }); err == nil || r != nil {
		if r != nil {
			_ = r.Close()
		}
		t.Fatal("file-only restoration gained service effects")
	}
	old := apkHostRestoreTestFixture(t, nil)
	if err := os.Remove(filepath.Join(old.host, "etc/runlevels/default/syswarden-core")); err != nil {
		t.Fatal(err)
	}
	if r, err := openAPKRemovalHostRestorerWithServiceScope(t.Context(), old.journal, old.host, old.lease, old.original.keys, func(context.Context) error { return nil }, func(context.Context) error { return nil }); err == nil || r != nil {
		if r != nil {
			_ = r.Close()
		}
		t.Fatal("legacy journal gained dormant-service restoration authority")
	}
}

func TestAPKRemovalRunlevelRestorationRefusesChangedManagerOrAdministratorState(t *testing.T) {
	for _, kind := range []string{"rc-configuration", "service-alias", "administrator-service", "active-marker", "pending-marker", "daemon-record", "scheduled-dependency", "service-directory", "world", "service-guard", "approval"} {
		t.Run(kind, func(t *testing.T) {
			f := apkRunlevelRestoreFixture(t, false)
			allow := true
			r := apkOpenRunlevelRestorer(t, f, func(context.Context) error {
				if !allow {
					return errors.New("independent service exclusion lost")
				}
				return nil
			})
			approval := apkTransitionDigest(r.Review())
			write := func(name, content string) {
				t.Helper()
				if err := mkdirAllSystemTestAt(f.host, filepath.Dir(name), 0755); err != nil {
					t.Fatal(err)
				}
				if err := writeSystemTestFileAt(f.host, name, []byte(content), 0644); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "rc-configuration":
				write("etc/rc.conf", "# Changed administrator global configuration\n")
			case "service-alias":
				if err := os.Symlink("syswarden-core", filepath.Join(f.host, "etc/init.d/new-alias")); err != nil {
					t.Fatal(err)
				}
			case "administrator-service":
				write("etc/init.d/administrator-service", "# Changed independent service\n")
			case "active-marker":
				if err := os.Symlink("/etc/init.d/syswarden-core", filepath.Join(f.host, "run/openrc/started/syswarden-core")); err != nil {
					t.Fatal(err)
				}
			case "pending-marker":
				write("run/openrc/starting/syswarden-core", "pending\n")
			case "daemon-record":
				write("run/openrc/daemons/syswarden-core/001", "retained\n")
			case "scheduled-dependency":
				write("run/openrc/scheduled/networking/syswarden-core", "pending\n")
			case "service-directory":
				if err := os.Rename(filepath.Join(f.host, "etc/runlevels/default"), filepath.Join(f.host, "etc/runlevels/retained-default")); err != nil {
					t.Fatal(err)
				}
			case "world":
				write("etc/apk/world", "changed\n")
			case "service-guard":
				allow = false
			case "approval":
				approval = apkTransitionDigest([]byte("different review"))
			}
			if err := r.Apply(t.Context(), approval); err == nil {
				t.Fatal("changed manager or administrator state admitted")
			}
			if len(r.applied) != 0 {
				t.Fatal("refusal published a restored entry")
			}
			if _, err := os.Lstat(filepath.Join(f.host, "etc/runlevels/default/syswarden-core")); !os.IsNotExist(err) {
				t.Fatal("refused restoration created a service link", err)
			}
		})
	}
}

func TestAPKRemovalRunlevelRestorationResumesExactPublishedInode(t *testing.T) {
	for _, point := range []string{"before-publication", "after-publication"} {
		t.Run(point, func(t *testing.T) {
			f := apkRunlevelRestoreFixture(t, true)
			r := apkOpenRunlevelRestorer(t, f, nil)
			review := r.Review()
			r.publish = func(a int, b string, c int, d string, flags uint) error {
				isLink := b == r.stageName("etc/runlevels/default/syswarden-core")
				if isLink && point == "before-publication" {
					return errors.New("injected runlevel publication interruption")
				}
				if err := unix.Renameat2(a, b, c, d, flags); err != nil {
					return err
				}
				if isLink {
					return errors.New("injected runlevel receipt interruption")
				}
				return nil
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(review)); err == nil {
				t.Fatal("injected interruption was not observed")
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r = apkOpenRunlevelRestorer(t, f, nil)
			if !bytes.Equal(review, r.Review()) {
				t.Fatal("resumed runlevel review changed")
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(review)); err != nil {
				t.Fatal(err)
			}
			apkAssertRestoredDirectoryTree(t, f, r)
		})
	}
}

func TestAPKRemovalRunlevelRestorationPreservesConcurrentAdministratorTarget(t *testing.T) {
	f := apkRunlevelRestoreFixture(t, false)
	r := apkOpenRunlevelRestorer(t, f, nil)
	target := filepath.Join(f.host, "etc/runlevels/default/syswarden-core")
	r.publish = func(a int, b string, c int, d string, flags uint) error {
		if b == r.stageName("etc/runlevels/default/syswarden-core") {
			if err := os.Symlink("../../init.d/administrator-service", target); err != nil {
				t.Fatal(err)
			}
		}
		return unix.Renameat2(a, b, c, d, flags)
	}
	if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err == nil {
		t.Fatal("concurrent administrator link accepted")
	}
	current, err := os.Readlink(target)
	if err != nil || current != "../../init.d/administrator-service" {
		t.Fatal("administrator link overwritten", err)
	}
	if _, exists := r.applied["etc/runlevels/default/syswarden-core"]; exists {
		t.Fatal("administrator link recorded as restored")
	}
}

func TestAPKRemovalRunlevelRestorationRejectsAlteredServiceEffectsOnResume(t *testing.T) {
	f := apkRunlevelRestoreFixture(t, false)
	r := apkOpenRunlevelRestorer(t, f, nil)
	r.publish = func(int, string, int, string, uint) error { return errors.New("injected interruption") }
	if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err == nil {
		t.Fatal("injected interruption was not observed")
	}
	name := filepath.Join(f.journal.path+"-host-restoration", "plan.json")
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	plan := r.plan
	plan.ServiceEffects.StartsServices = true
	raw, err := apkExecutionJSON(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if resumed, err := openAPKRemovalHostRestorerWithServiceScope(t.Context(), f.journal, f.host, f.lease, f.original.keys, func(context.Context) error { return nil }, func(context.Context) error { return nil }); err == nil || resumed != nil {
		if resumed != nil {
			_ = resumed.Close()
		}
		t.Fatal("saved plan silently gained service activation effects")
	}
}

func TestAPKRemovalRunlevelRestorationBindsExternalAdministratorAliasBytes(t *testing.T) {
	const content = "# Unrelated administrator service endpoint\n"
	host, record, _, evidence, _ := apkDormantServicesFixture(t, "syswarden-base", func(host string) {
		for _, name := range []string{"usr/local/etc/init.d", "usr/local/lib"} {
			if err := mkdirAllSystemTestAt(host, name, 0755); err != nil {
				t.Fatal(err)
			}
		}
		if err := writeSystemTestFileAt(host, "usr/local/lib/administrator-service", []byte(content), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/usr/local/lib/administrator-service", filepath.Join(host, "usr/local/etc/init.d/administrator-alias")); err != nil {
			t.Fatal(err)
		}
	})
	witness, _ := apkDormantServicesCapture(t, host, record, evidence)
	found := false
	for _, input := range witness.Inputs {
		if input.Path == "usr/local/lib/administrator-service" {
			found = input.Kind == "file" && input.ContentSHA256 == apkTransitionDigest([]byte(content))
		}
	}
	if !found {
		t.Fatal("external administrator endpoint bytes were not bound")
	}
	r := &apkRemovalHostRestorer{host: host, dormant: witness}
	if err := r.checkAdditionalDormantInputs(t.Context()); err != nil {
		t.Fatal("unchanged external endpoint refused", err)
	}
	if err := writeSystemTestFileAt(host, "usr/local/lib/administrator-service", []byte("# Changed independent endpoint\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.checkAdditionalDormantInputs(t.Context()); err == nil {
		t.Fatal("changed external endpoint accepted")
	}
}

func apkRunlevelRecoveryBridgeFixture(t *testing.T) (*apkHostRestoreFixture, *apkRemovalKeeperBridge) {
	t.Helper()
	f := apkRunlevelRestoreFixture(t, true)
	if err := f.lease.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot, err := f.journal.originalSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	c := &apkRemovalKeeperRecovery{host: f.host, plan: f.journal.record.Plan, snapshot: snapshot}
	store, err := openAPKRemovalStore(t.Context(), f.host, false)
	if err != nil {
		t.Fatal(err)
	}
	b := &apkRemovalKeeperBridge{host: f.host, recovery: c, journal: f.journal, store: store}
	t.Cleanup(func() { _ = b.Close() })
	// As in the existing recovery bridge fixture, four distinct inert children
	// establish real kernel reaping. Their metadata is not native role admission.
	for range 4 {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		t.Cleanup(cancel)
		child := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestAPKRemovalKeeperExitHelper$", "-test.timeout=15s")
		child.Env = append(os.Environ(), "SYSWARDEN_TEST_KEEPER_EXIT=inert-v1")
		child.WaitDelay = time.Second
		input, err := child.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = input.Close()
			if child.ProcessState == nil {
				_ = child.Process.Kill()
				_ = child.Wait()
			}
		})
		fd, err := unix.PidfdOpen(child.Process.Pid, 0)
		if err != nil {
			t.Fatal(err)
		}
		c.handles = append(c.handles, os.NewFile(uintptr(fd), "inert-runlevel-role"))
		if err := errors.Join(input.Close(), child.Wait()); err != nil {
			t.Fatal(err)
		}
	}
	return f, b
}

func TestAPKRemovalRunlevelRestorationResumesInFreshProcess(t *testing.T) {
	if os.Getenv("SYSWARDEN_DURABLE_RUNLEVEL_CHILD") == "private-fixture-v1" {
		host, digest := os.Getenv("SYSWARDEN_DURABLE_RUNLEVEL_ROOT"), os.Getenv("SYSWARDEN_DURABLE_RUNLEVEL_DIGEST")
		key, err := base64.StdEncoding.Strict().DecodeString(os.Getenv("SYSWARDEN_DURABLE_RUNLEVEL_KEY"))
		if err != nil || len(key) != ed25519.PublicKeySize {
			t.Fatal("invalid private signing fixture public key")
		}
		approved, err := base64.StdEncoding.Strict().DecodeString(os.Getenv("SYSWARDEN_DURABLE_RUNLEVEL_REVIEW"))
		if err != nil {
			t.Fatal(err)
		}
		guard := func(context.Context) error { return nil }
		refuse := os.Getenv("SYSWARDEN_DURABLE_RUNLEVEL_REFUSE") == "yes"
		if refuse {
			guard = func(context.Context) error { return errors.New("independent service exclusion unavailable") }
		}
		s, err := resumeAPKRemovalDormantServiceRestoration(t.Context(), host, digest, map[string]ed25519.PublicKey{testReleaseKeyID: key}, func(context.Context) error { return nil }, guard)
		if refuse {
			if s != nil {
				_ = s.Close()
			}
			if err == nil {
				t.Fatal("fresh observer admitted an unavailable manager guard")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		review, err := s.Review(t.Context())
		if err != nil || !bytes.Equal(review, approved) {
			t.Fatal("fresh observer changed exact service-effects review", err)
		}
		if err := s.Apply(t.Context(), apkTransitionDigest(approved)); err != nil {
			t.Fatal(err)
		}
		if len(s.restorer.applied) != len(s.restorer.operations()) {
			t.Fatal("fresh observer left incomplete receipts")
		}
		return
	}
	for _, kind := range []string{"before-publication", "after-publication", "missing-manager-guard"} {
		t.Run(kind, func(t *testing.T) {
			f, b := apkRunlevelRecoveryBridgeFixture(t)
			s, err := b.BeginDormantServiceRestoration(t.Context(), f.original.keys, func(context.Context) error { return nil }, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			review, err := s.Review(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := os.ReadFile(filepath.Join(f.journal.path, apkRemovalReapedLeaf))
			if err != nil {
				t.Fatal(err)
			}
			if kind != "before-publication" {
				s.restorer.publish = func(a int, stage string, c int, name string, flags uint) error {
					if err := unix.Renameat2(a, stage, c, name, flags); err != nil {
						return err
					}
					if stage == s.restorer.stageName("etc/runlevels/default/syswarden-core") {
						return errors.New("injected runlevel receipt interruption")
					}
					return nil
				}
				if err := s.Apply(t.Context(), apkTransitionDigest(review)); err == nil {
					t.Fatal("injected interruption was not observed")
				}
			}
			digest, journalPath := f.journal.digest, f.journal.path
			if err := errors.Join(b.Close(), f.original.file.Close()); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(f.original.path); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(f.host, "opt/syswarden")); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestAPKRemovalRunlevelRestorationResumesInFreshProcess$", "-test.timeout=20s")
			cmd.Env = append(os.Environ(), "SYSWARDEN_DURABLE_RUNLEVEL_CHILD=private-fixture-v1", "SYSWARDEN_DURABLE_RUNLEVEL_ROOT="+f.host, "SYSWARDEN_DURABLE_RUNLEVEL_DIGEST="+digest, "SYSWARDEN_DURABLE_RUNLEVEL_KEY="+base64.StdEncoding.EncodeToString(f.original.keys[testReleaseKeyID]), "SYSWARDEN_DURABLE_RUNLEVEL_REVIEW="+base64.StdEncoding.EncodeToString(review))
			if kind == "missing-manager-guard" {
				cmd.Env = append(cmd.Env, "SYSWARDEN_DURABLE_RUNLEVEL_REFUSE=yes")
			}
			cmd.WaitDelay = time.Second
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("fresh runlevel observer failed: %v: %s", err, out)
			}
			after, err := readSystemTestFileAt(journalPath, apkRemovalReapedLeaf)
			if err != nil || !bytes.Equal(after, receipt) {
				t.Fatal("fresh observer changed original reaping evidence", err)
			}
			if kind == "missing-manager-guard" {
				if _, err := os.Lstat(filepath.Join(f.host, "etc/runlevels/default/syswarden-firewall")); !os.IsNotExist(err) {
					t.Fatal("refused fresh observer restored a link", err)
				}
			} else {
				for _, service := range []string{"syswarden-core", "syswarden-firewall", "administrator-service"} {
					target, err := os.Readlink(filepath.Join(f.host, "etc/runlevels/default", service))
					if err != nil || target != "../../init.d/"+service {
						t.Fatal("fresh observer lost original or administrator membership", err)
					}
				}
			}
			inspected, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), f.host, digest, f.original.keys)
			if err != nil || inspected == nil || !inspected.RecoveryRequired || inspected.MutationAuthorized || inspected.RuntimeRulesRetained {
				t.Fatal("fresh observer invented terminal acceptance", inspected, err)
			}
		})
	}
}
