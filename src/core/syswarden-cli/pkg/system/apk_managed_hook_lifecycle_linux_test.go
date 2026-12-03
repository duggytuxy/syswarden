//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The lifecycle tests exercise durable handoff consumption. Real package submission
// is verified separately by the managed install adapter.
func fixtureAPKManagedWitness(context.Context) (*apkManagedInstallWitness, error) {
	cli := nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: 1, Inode: 31, Size: 32, Mode: 0100750, Links: 1}, SHA256: apkTransitionDigest([]byte("fixture:" + qualificationPackageCLIPath + "\n"))}
	return &apkManagedInstallWitness{
		Boot:        "11111111-1111-1111-1111-111111111111",
		Manager:     apkNativeProcess{PID: 100, ParentPID: 99, Start: 12, Executable: nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: 1, Inode: 30, Size: 32, Mode: 0100750, Links: 1}, SHA256: apkTransitionDigest([]byte("fixture manager"))}},
		Coordinator: apkNativeProcess{PID: 99, Start: 11, Executable: cli},
		Archive:     apkTransitionIdentity{Device: 1, Inode: 21, Mode: 0100400, Size: 100},
		Directory:   apkTransitionIdentity{Device: 1, Inode: 22, Mode: 0040700},
		Alias:       apkTransitionIdentity{Device: 1, Inode: 23, Mode: 0120777, Links: 1},
		Argument:    "/var/tmp/syswarden-update-fixture/exact.apk",
	}, nil
}

func stageManagedAPKFixture(ctx context.Context, host string) error {
	return stageFreshAPKLaunchersWithWitnessAt(ctx, host, nil, apkRecoveryClosureDefaultIO(), fixtureAPKManagedWitness)
}

func managedAPKFixtureSigningKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("public deterministic seed for APK hook lifecycle tests"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func readManagedAPKFixtureClosure(journal *pinnedServiceDirectory, plan string, witness *apkManagedInstallWitness, native apkLauncherNativeRecord, submitted string) error {
	key := managedAPKFixtureSigningKey().Public().(ed25519.PublicKey)
	return validateAPKManagedInstallClosureWithKeys(journal, plan, witness, native, submitted, map[string]ed25519.PublicKey{testReleaseKeyID: key})
}

func inspectManagedAPKFixture(ctx context.Context, host string) (_ *apkLauncherLifecycleRemoval, result error) {
	s, err := openAPKLauncherLifecycleStore(ctx, host, false)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.close())
		}
	}()
	s.verifyManagedClosure = readManagedAPKFixtureClosure
	return inspectAPKLauncherLifecycleSource(s, false, nil, false, true)
}

func retireManagedAPKFixture(ctx context.Context, host string) (result error) {
	h, err := inspectManagedAPKFixture(ctx, host)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, h.close()) }()
	return h.retire()
}

func managedAPKFixtureAuthority(t *testing.T, host string) apkManagedFreshAuthority {
	return func(_ context.Context, intent apkFreshLauncherIntent, native apkLauncherNativeRecord) (string, error) {
		if native.Name != "syswarden" || !apkPayloadUsesManagedHook(intent.Payload) || intent.ManagedInstall == nil {
			return "", errors.New("test fixture submission differs")
		}
		raw, err := apkLauncherCanonical(intent)
		if err != nil {
			return "", err
		}
		plan := apkTransitionDigest(raw)
		name, err := packageFilenameForName(native.Version, packageFormatAPK, "amd64", native.Name)
		if err != nil {
			return "", err
		}
		witness := intent.ManagedInstall
		payload := bytes.Repeat([]byte("x"), int(witness.Archive.Size))
		manifest := testUpdateManifest(t, native.Version, payload)
		manifestRaw := testMarshalManifest(t, manifest)
		signature := testSignManifest(managedAPKFixtureSigningKey(), manifestRaw)
		artifact, err := manifest.artifactFor(packageTarget{packageName: native.Name, os: "linux", architecture: "amd64", format: packageFormatAPK, filename: name, installer: "/sbin/apk"})
		if err != nil {
			return "", err
		}
		claim := apkManagedRelease{Name: native.Name, Version: native.Version, Manifest: manifestRaw, Signature: signature, ManifestSHA256: apkTransitionDigest(manifestRaw), SignatureSHA256: apkTransitionDigest(signature),
			Artifact: artifact, NativeChecksum: native.Checksum, CLISHA256: witness.Coordinator.Executable.SHA256, HookSHA256: APKRecoveryHookSHA256()}

		closed := apkManagedInstallClosed{Schema: "syswarden-apk-managed-install-closed/v1", IntentSHA256: plan, Release: claim, Native: native, Submission: *witness, SuccessfulPID: witness.Manager.PID}
		raw, err = apkLauncherCanonical(closed)
		if err != nil {
			return "", err
		}
		dir, err := openExistingPinnedServiceDirectory(filepath.Join(host, apkLauncherLifecycleRoot, "fresh-"+plan))
		if err != nil {
			return "", err
		}
		defer dir.close()
		if _, err := dir.root.Lstat(apkManagedInstallRecord); errors.Is(err, os.ErrNotExist) {
			if err := writeAPKManagedHookRecord(dir, apkManagedInstallRecord, raw); err != nil {
				return "", err
			}
		} else if err != nil {
			return "", err
		}
		return apkTransitionDigest(raw), nil
	}
}

func completeManagedAPKFixture(t *testing.T, host string, fault func(string) error) error {
	return completeFreshAPKLaunchersWithReaderAt(t.Context(), host, fault, managedAPKFixtureAuthority(t, host), readManagedAPKFixtureClosure)
}

func managedAPKFixtureRoot(t *testing.T, host string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func managedAPKFreshFixture(t *testing.T) string {
	t.Helper()
	previous := Version
	Version = "v5.00.1"
	t.Cleanup(func() { Version = previous })
	host := freshAPKFixture(t, true)
	if err := os.Remove(filepath.Join(host, apkRecoveryHookInstalledPath)); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureWrite(t, host, apkRecoveryHookSourcePath, []byte(apkRecoveryHookSource), 0755)
	freshAPKFixtureWrite(t, host, apkTransitionGateDirectory+"/administrator", []byte("administrator fixture\n"), 0755)
	return host
}

func TestManagedAPKHookInterruptedPublicationAndRemoval(t *testing.T) {
	for _, phase := range []string{"before-managed-hook-private-link", "after-managed-hook-private-link", "before-managed-hook-link", "after-managed-hook-link"} {
		t.Run(phase, func(t *testing.T) {
			host := managedAPKFreshFixture(t)
			folder := filepath.Join(host, apkTransitionGateDirectory)
			original, err := os.Stat(folder)
			if err != nil {
				t.Fatal(err)
			}
			admin, err := os.Stat(filepath.Join(folder, "administrator"))
			if err != nil {
				t.Fatal(err)
			}
			if err := stageManagedAPKFixture(t.Context(), host); err != nil {
				t.Fatal(err)
			}
			if err := completeManagedAPKFixture(t, host, nil); err == nil {
				t.Fatal("published before APK committed")
			}
			if _, err := os.Lstat(filepath.Join(host, apkRecoveryHookInstalledPath)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("public hook before registration: %v", err)
			}
			freshAPKFixtureCommit(t, host, true)
			if err := completeFreshAPKLaunchersAt(t.Context(), host, nil); err == nil {
				t.Fatal("accepted a bare completion without native submission custody")
			}
			stop := errors.New("controlled interruption")
			fault := func(at string) error {
				if at == phase {
					return stop
				}
				return nil
			}
			if err := completeManagedAPKFixture(t, host, fault); !errors.Is(err, stop) {
				t.Fatalf("interruption: %v", err)
			}
			if err := completeManagedAPKFixture(t, host, nil); err != nil {
				t.Fatal(err)
			}
			verified, err := inspectManagedAPKFixture(t.Context(), host)
			if err != nil {
				t.Fatal(err)
			}
			if err := verified.close(); err != nil {
				t.Fatal(err)
			}
			freshAPKFixtureBarrier(t, host)
			h, err := inspectManagedAPKFixture(t.Context(), host)
			if err != nil {
				t.Fatal(err)
			}
			retirePhase := "after-managed-hook-quarantine"
			if phase == "before-managed-hook-private-link" {
				retirePhase = "after-managed-hook-private-unlink"
			}
			if phase == "after-managed-hook-private-link" {
				retirePhase = "after-managed-hook-withdrawal-intent"
			}
			h.store.fault = func(at string) error {
				if at == retirePhase {
					return stop
				}
				return nil
			}
			if err := errors.Join(h.retire(), h.close()); !errors.Is(err, stop) {
				t.Fatalf("retirement interruption: %v", err)
			}
			if err := retireManagedAPKFixture(t.Context(), host); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(filepath.Join(host, apkRecoveryHookInstalledPath)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("remaining hook: %v", err)
			}
			actual, err := os.Stat(folder)
			if err != nil || !os.SameFile(original, actual) {
				t.Fatalf("shared directory changed: %v", err)
			}
			actual, err = os.Stat(filepath.Join(folder, "administrator"))
			if err != nil || !os.SameFile(admin, actual) {
				t.Fatalf("administrator hook changed: %v", err)
			}
			data, err := managedAPKFixtureRoot(t, host).ReadFile(apkTransitionGateDirectory + "/administrator")
			if err != nil || string(data) != "administrator fixture\n" {
				t.Fatalf("administrator bytes changed: %v", err)
			}
		})
	}
}

func TestManagedAPKHookRefusesAmbiguousOriginal(t *testing.T) {
	for _, which := range []string{"before-enrollment", "after-enrollment", "after-publication", "missing-after-move", "replaced-parent"} {
		t.Run(which, func(t *testing.T) {
			host := managedAPKFreshFixture(t)
			public := filepath.Join(host, apkRecoveryHookInstalledPath)
			collide := func() {
				freshAPKFixtureWrite(t, host, apkRecoveryHookInstalledPath, []byte(apkRecoveryHookSource), 0755)
			}
			if which == "before-enrollment" {
				collide()
				if err := stageManagedAPKFixture(t.Context(), host); err == nil {
					t.Fatal("staged a pre-existing public hook")
				}
				return
			}
			if err := stageManagedAPKFixture(t.Context(), host); err != nil {
				t.Fatal(err)
			}
			freshAPKFixtureCommit(t, host, true)
			if which == "replaced-parent" {
				parent := filepath.Dir(public)
				if err := os.Rename(parent, parent+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(parent, 0755); err != nil { // #nosec G301 -- reproduce the original public parent mode so replacement changes its identity alone
					t.Fatal(err)
				}
				if err := completeManagedAPKFixture(t, host, nil); err == nil {
					t.Fatal("published into a replacement parent")
				}
				return
			}
			if which == "after-enrollment" {
				collide()
				if err := completeManagedAPKFixture(t, host, nil); err == nil {
					t.Fatal("adopted a competing public hook")
				}
			} else if which == "missing-after-move" {
				stop := errors.New("controlled interruption")
				if err := completeManagedAPKFixture(t, host, func(at string) error {
					if at == "after-managed-hook-link" {
						return stop
					}
					return nil
				}); !errors.Is(err, stop) {
					t.Fatal(err)
				}
				if err := os.Rename(public, public+".held"); err != nil {
					t.Fatal(err)
				}
				if err := completeManagedAPKFixture(t, host, nil); err == nil {
					t.Fatal("issued a replacement for a missing armed hook")
				}
				return
			} else {
				if err := completeManagedAPKFixture(t, host, nil); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(public, public+".held"); err != nil {
					t.Fatal(err)
				}
				collide()
				freshAPKFixtureBarrier(t, host)
				if err := retireManagedAPKFixture(t.Context(), host); err == nil {
					t.Fatal("retired an identical administrator replacement")
				}
			}
			raw, err := managedAPKFixtureRoot(t, host).ReadFile(apkRecoveryHookInstalledPath)
			if err != nil || string(raw) != apkRecoveryHookSource {
				t.Fatalf("competing hook changed: %v", err)
			}
		})
	}
}

func TestManagedAPKHookPreservesConflictingPackageClaim(t *testing.T) {
	host := managedAPKFreshFixture(t)
	if err := stageManagedAPKFixture(t.Context(), host); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureCommit(t, host, true)
	if err := completeManagedAPKFixture(t, host, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := managedAPKFixtureRoot(t, host).ReadFile("lib/apk/db/installed")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, []byte("P:third-party\nV:1.0-r0\nA:x86_64\nF:etc/apk/commit_hooks.d\nR:syswarden-recovery\na:0:0:755\nZ:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n")...)
	freshAPKFixtureWrite(t, host, "lib/apk/db/installed", raw, 0644)
	records, err := parseAPKLauncherRegistrations(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := records["third-party"].entries[apkRecoveryHookInstalledPath]; !found {
		t.Fatal("test fixture is missing its competing public claim")
	}
	freshAPKFixtureBarrier(t, host)
	if err := retireManagedAPKFixture(t.Context(), host); err == nil {
		t.Fatal("retired a hook now claimed by another package")
	}
	if got, err := managedAPKFixtureRoot(t, host).ReadFile(apkRecoveryHookInstalledPath); err != nil || string(got) != apkRecoveryHookSource {
		t.Fatalf("competing public claim changed: %v", err)
	}
}

func TestManagedAPKHookRefusesChangedSubmissionDuringPublication(t *testing.T) {
	host := managedAPKFreshFixture(t)
	if err := stageManagedAPKFixture(t.Context(), host); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureCommit(t, host, true)
	changed := false
	authority := func(ctx context.Context, intent apkFreshLauncherIntent, native apkLauncherNativeRecord) (string, error) {
		if changed {
			return apkTransitionDigest([]byte("different test archive handoff")), nil
		}
		return managedAPKFixtureAuthority(t, host)(ctx, intent, native)
	}
	fault := func(phase string) error {
		if phase == "before-managed-hook-link" {
			changed = true
		}
		return nil
	}
	if err := completeFreshAPKLaunchersWithReaderAt(t.Context(), host, fault, authority, readManagedAPKFixtureClosure); err == nil {
		t.Fatal("published across a changed native archive handoff")
	}
	if _, err := os.Lstat(filepath.Join(host, apkRecoveryHookInstalledPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("public recovery hook changed: %v", err)
	}
	if err := completeFreshAPKLaunchersWithReaderAt(t.Context(), host, nil, authority, readManagedAPKFixtureClosure); err == nil {
		t.Fatal("resumed with an unrelated native archive handoff")
	}
}

func TestManagedAPKHookUnexplainedDisappearanceAfterRetirementIntent(t *testing.T) {
	host := managedAPKFreshFixture(t)
	if err := stageManagedAPKFixture(t.Context(), host); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureCommit(t, host, true)
	if err := completeManagedAPKFixture(t, host, nil); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureBarrier(t, host)
	h, err := inspectManagedAPKFixture(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	stop := errors.New("interrupted before private quarantine")
	h.store.fault = func(at string) error {
		if at == "after-managed-hook-withdrawal-intent" {
			return stop
		}
		return nil
	}
	if err := errors.Join(h.retire(), h.close()); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	public := filepath.Join(host, apkRecoveryHookInstalledPath)
	retained := public + ".administrator-copy"
	if err := os.Rename(public, retained); err != nil {
		t.Fatal(err)
	}
	if err := retireManagedAPKFixture(t.Context(), host); err == nil {
		t.Fatal("accepted a missing public hook without a witnessed private quarantine")
	}
	if got, err := managedAPKFixtureRoot(t, host).ReadFile(apkRecoveryHookInstalledPath + ".administrator-copy"); err != nil || string(got) != apkRecoveryHookSource {
		t.Fatalf("administrator name changed: %v", err)
	}
}

func TestManagedAPKHookMissingNativeClosurePreservesLiveHook(t *testing.T) {
	host := managedAPKFreshFixture(t)
	if err := stageManagedAPKFixture(t.Context(), host); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureCommit(t, host, true)
	if err := completeManagedAPKFixture(t, host, nil); err != nil {
		t.Fatal(err)
	}
	h, err := inspectManagedAPKFixture(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(h.journal.file.Name(), apkManagedInstallRecord)
	if err := h.close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureBarrier(t, host)
	if err := retireManagedAPKFixture(t.Context(), host); err == nil {
		t.Fatal("accepted a managed hook receipt after loss of its native source closure")
	}
	if got, err := managedAPKFixtureRoot(t, host).ReadFile(apkRecoveryHookInstalledPath); err != nil || string(got) != apkRecoveryHookSource {
		t.Fatalf("live recovery hook changed: %v", err)
	}
}

func TestManagedAPKHookUnwitnessedNativeInstallCannotPublish(t *testing.T) {
	host := managedAPKFreshFixture(t)
	noWitness := func(context.Context) (*apkManagedInstallWitness, error) { return nil, nil }
	if err := stageFreshAPKLaunchersWithWitnessAt(t.Context(), host, nil, apkRecoveryClosureDefaultIO(), noWitness); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureCommit(t, host, true)
	authority := func(context.Context, apkFreshLauncherIntent, apkLauncherNativeRecord) (string, error) {
		return apkTransitionDigest([]byte("unwitnessed archive assertion")), nil
	}
	if err := completeFreshAPKLaunchersWithAuthorityAt(t.Context(), host, nil, authority); err == nil {
		t.Fatal("accepted an on-disk package without the original native witness")
	}
	if _, err := os.Lstat(filepath.Join(host, apkRecoveryHookInstalledPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("public recovery hook changed: %v", err)
	}
}
