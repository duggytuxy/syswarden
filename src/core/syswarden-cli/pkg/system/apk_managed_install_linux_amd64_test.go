//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func managedAPKPrivateFixtureDir(t *testing.T) string {
	t.Helper()
	path, err := os.MkdirTemp(t.TempDir(), "private-")
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func managedAPKBundleFixture(t *testing.T, name string) (string, string, map[string]ed25519.PublicKey, []byte) {
	t.Helper()
	const version = "v5.00.0"
	controls := apkTransitionFixtureControls()
	controls[0].content = nativeHeaderTestAPKInfo(name)
	controls[0].header.Size = int64(len(controls[0].content))
	wire := apkTransitionFixtureArchiveWithControls(t, apkManagedHookFixtureMembers(), controls, true)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{testReleaseKeyID: pub}
	manifest := testMarshalManifest(t, testUpdateManifest(t, version, wire))
	filename, err := packageFilenameForName(version, packageFormatAPK, "amd64", name)
	if err != nil {
		t.Fatal(err)
	}
	root := managedAPKPrivateFixtureDir(t)
	anchor := managedAPKFixtureRoot(t, root)
	for name, content := range map[string][]byte{filename: wire, updateManifestAssetName: manifest, updateManifestSignatureAssetName: testSignManifest(priv, manifest)} {
		if err := anchor.WriteFile(name, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root, filename, keys, wire
}

func TestAPKManagedInstallAuthenticatedSource(t *testing.T) {
	for _, name := range []string{"syswarden", "syswarden-base"} {
		for _, condition := range []string{"exact", "altered-signature", "replaced-archive", "untrusted-manager", "wrong-name"} {
			t.Run(name+"/"+condition, func(t *testing.T) {
				root, filename, keys, wire := managedAPKBundleFixture(t, name)
				anchor := managedAPKFixtureRoot(t, root)
				switch condition {
				case "altered-signature":
					sig, err := anchor.ReadFile(updateManifestSignatureAssetName)
					if err != nil {
						t.Fatal(err)
					}
					if err := anchor.WriteFile(updateManifestSignatureAssetName, testTamperedSignature(t, sig), 0600); err != nil {
						t.Fatal(err)
					}
				case "replaced-archive":
					altered := bytes.Clone(wire)
					altered[len(altered)-1] ^= 1
					if err := anchor.WriteFile(filename, altered, 0600); err != nil {
						t.Fatal(err)
					}
				}
				calls := 0
				verify := func(ctx context.Context, candidate authenticatedAPKCandidate) error {
					calls++
					if condition == "untrusted-manager" {
						return errors.New("fixture native trust refusal")
					}
					return verifySecurePackageForInstallation(candidate.file, candidate.path, candidate.artifact, candidate.uid)
				}
				selected := name
				if condition == "wrong-name" {
					if name == "syswarden" {
						selected = "syswarden-base"
					} else {
						selected = "syswarden"
					}
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				source, err := openAPKManagedInstallSource(ctx, root, selected, "v5.00.0", keys, verify)
				if condition != "exact" {
					if err == nil {
						if err := source.file.Close(); err != nil {
							t.Error(err)
						}
						t.Fatal("invalid first-installation source accepted")
					}
					if condition == "altered-signature" && calls != 0 {
						t.Fatal("untrusted release reached the native verifier")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				defer source.file.Close()
				if calls != 1 || source.release.Artifact.SHA256 != apkTransitionDigest(wire) || source.release.HookSHA256 != APKRecoveryHookSHA256() {
					t.Fatal("submitted source identity differs")
				}
				if err := anchor.WriteFile(filename, []byte("different named archive"), 0600); err != nil {
					t.Fatal(err)
				}
				hash, err := hashAPKRemovalLaunchArchive(ctx, source.file, source.release.Artifact.Size)
				if err != nil || hash != source.release.Artifact.SHA256 {
					t.Fatal("the sealed submission changed with its former name", err)
				}
			})
		}
	}
}

func TestAPKManagedInstallPhysicalOriginAndExit(t *testing.T) {
	const name, version = "syswarden", "v5.00.0"
	root, filename, keys, _ := managedAPKBundleFixture(t, name)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	source, err := openAPKManagedInstallSource(ctx, root, name, version, keys, func(context.Context, authenticatedAPKCandidate) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer source.file.Close()
	if err := os.Remove(filepath.Join(root, filename)); err != nil {
		t.Fatal(err)
	}
	for _, condition := range []string{"exact", "archive-only", "receipt-only", "changed-cli", "failed-exit", "swapped-archive", "foreign-process", "registration", "manager-image"} {
		t.Run(condition, func(t *testing.T) {
			path := managedAPKPrivateFixtureDir(t)
			journal, err := openExistingPinnedServiceDirectory(path)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.close()
			witness, err := fixtureAPKManagedWitness(ctx)
			if err != nil {
				t.Fatal(err)
			}
			witness.Coordinator.Executable.SHA256 = source.release.CLISHA256
			witness.Archive.Size = source.release.Artifact.Size
			native := apkLauncherNativeRecord{Name: name, Version: version, Checksum: source.release.NativeChecksum, RecordSHA256: apkTransitionDigest([]byte("fixture native registration"))}
			var files []apkLauncherPayloadFile
			modes := apkManagedHookPayloadModes()
			for _, member := range source.inventory {
				if member.Stream == "apk-data" && !member.Directory {
					mode, found := modes[member.Path]
					if !found || mode&syscall.S_IFMT != syscall.S_IFREG || int64(mode&07777) != member.Mode {
						t.Fatalf("unexpected fixture mode for %s: %#o", member.Path, member.Mode)
					}
					files = append(files, apkLauncherPayloadFile{Path: member.Path, SHA256: member.SHA256, Identity: apkTransitionIdentity{Mode: mode, Size: member.Size, Links: 1}})
				}
			}
			if err := source.attestPayload(files, native); err != nil {
				t.Fatal(err)
			}
			files[0].SHA256 = apkTransitionDigest([]byte("unrelated installed file"))
			if source.attestPayload(files, native) == nil {
				t.Fatal("changed installed payload accepted")
			}
			plan := apkTransitionDigest([]byte("original fixture plan"))
			closed := apkManagedInstallClosed{"syswarden-apk-managed-install-closed/v1", plan, source.release, native, *witness, witness.Manager.PID}
			switch condition {
			case "changed-cli":
				closed.Release.CLISHA256 = apkTransitionDigest([]byte("other coordinator"))
				witness.Coordinator.Executable.SHA256 = closed.Release.CLISHA256
				closed.Submission = *witness
			case "failed-exit":
				closed.SuccessfulPID = 0
			case "manager-image":
				witness.Manager.Executable.Identity.Inode = 0
				closed.Submission = *witness
			case "foreign-process":
				closed.Submission.Manager.Start++
			case "registration":
				closed.Release.NativeChecksum = "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="
				native.Checksum = closed.Release.NativeChecksum
				closed.Native = native
			}
			raw, err := apkLauncherCanonical(closed)
			if err != nil {
				t.Fatal(err)
			}
			if condition != "archive-only" {
				if err := writeAPKHookDirectoryRecord(journal, apkManagedInstallRecord, raw); err != nil {
					t.Fatal(err)
				}
			}
			if condition != "receipt-only" {
				if err := retainAPKManagedArchive(ctx, journal, source.file, source.release.Artifact); err != nil {
					t.Fatal(err)
				}
			}
			if condition == "swapped-archive" {
				target := filepath.Join(path, apkManagedInstallArchive)
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, []byte("unrelated archive"), 0400); err != nil {
					t.Fatal(err)
				}
			}
			err = validateAPKManagedInstallRecordWithKeys(journal, plan, witness, native, apkTransitionDigest(raw), keys)
			if (condition == "exact") != (err == nil) {
				t.Fatalf("physical origin and manager exit: %v", err)
			}
		})
	}
}

func TestAPKManagedInstallPreflightPreservesExistingArchivePaths(t *testing.T) {
	for _, state := range []string{"absent", "shared-parent", "administrator-file", "replaced-parent", "different-directory-mode", "overflow-directory-mode", "absent-package-file"} {
		t.Run(state, func(t *testing.T) {
			host := t.TempDir()
			root := managedAPKFixtureRoot(t, host)
			records := map[string]apkLauncherRegistration{}
			path := "shared/completion"
			inventory := []apkTransitionMember{{Stream: "apk-data", Path: "shared", Mode: 0755, Directory: true}, {Stream: "apk-data", Path: path, Mode: 0644}}
			switch state {
			case "shared-parent", "administrator-file", "overflow-directory-mode":
				if err := root.Mkdir("shared", 0700); err != nil {
					t.Fatal(err)
				}
				if err := root.Chmod("shared", 0755); err != nil { // #nosec G302 -- [0755] Reproduce the exact shared archive directory mode for managed install admission.
					t.Fatal(err)
				}
				if state == "overflow-directory-mode" {
					inventory[0].Mode = (1 << 32) | 0755
				}
				if state == "administrator-file" {
					if err := root.WriteFile(path, []byte("administrator file"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			case "replaced-parent":
				if err := root.Symlink(".", "shared"); err != nil {
					t.Fatal(err)
				}
			case "different-directory-mode":
				if err := root.Mkdir("shared", 0700); err != nil {
					t.Fatal(err)
				}
			case "absent-package-file":
				records["other"] = apkLauncherRegistration{entries: map[string]apkLauncherRegisteredEntry{path: {}}}
			}
			err := requireAbsentAPKManagedPayload(t.Context(), root, records, inventory)
			if (state == "shared-parent" || state == "absent") != (err == nil) {
				t.Fatalf("archive ownership preflight: %v", err)
			}
			if state == "administrator-file" {
				raw, err := root.ReadFile(path)
				if err != nil || string(raw) != "administrator file" {
					t.Fatal("administrator file changed", err)
				}
			}
		})
	}
}
