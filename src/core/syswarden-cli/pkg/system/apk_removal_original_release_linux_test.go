//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Synthetic archives and test-only signing keys establish the verifier's
// boundary. No native execution, published release or recovery closure is claimed.
func apkKeeperReleaseFixture(t *testing.T, name string) (string, apkRemovalKeeperJournalRecord, *os.File, *apkRemovalHostEvidence, authenticatedAPKCandidate) {
	t.Helper()
	original, _, _ := apkTransitionFixtureForName(t, name)
	host, _, _, _ := originalRuntimeFixture(t, true)
	for _, member := range apkTransitionFixtureMembers() {
		if member.header.Typeflag == '0' && strings.HasPrefix(member.header.Name, "opt/syswarden/") {
			if member.header.Mode < 0 || member.header.Mode > 0777 {
				t.Fatal("unexpected executable fixture permission bits")
			}
			if err := writeSystemTestFileAt(host, member.header.Name, member.content, member.header.FileInfo().Mode().Perm()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.MkdirAll(filepath.Join(host, "var/backups"), 0700); err != nil {
		t.Fatal(err)
	}
	store, err := openAPKRemovalStore(t.Context(), host, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	record, _ := apkKeeperJournalFixture(t, name)
	proposal, err := captureAPKOriginalPayloadProposalAt(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := apkExecutionJSON(proposal)
	if err != nil {
		t.Fatal(err)
	}
	record.OriginalPayload, record.OriginalPayloadSHA256 = proposal, apkTransitionDigest(raw)
	record.Schema = apkRemovalKeeperReleaseJournalSchema
	record.OriginalRelease = apkRemovalReleaseBinding(&original)
	checksum, err := readAuthenticatedAPKRegistrationChecksum(t.Context(), original.file)
	if err != nil {
		t.Fatal(err)
	}
	record.Plan.Original.Selected.InstalledVersion = original.version
	record.Plan.Original.Selected.APKChecksum = checksum
	record.Plan.Original.CLISHA256 = original.cliSHA256
	record.Plan.Supervisor.Executable.SHA256 = original.cliSHA256
	record.Plan.Helper.SHA256 = original.cliSHA256
	record.Helper.Executable = record.Plan.Helper
	world := []byte(name + "><" + checksum + "\n")
	database := []byte("P:" + name + "\nV:" + strings.TrimPrefix(original.version, "v") + "-r0\nA:x86_64\nC:" + checksum + "\nf:S\nF:opt/syswarden/bin\nR:syswarden-cli\n\n")
	snapshot, digest, err := sealAPKRemovalOriginalSnapshot(record.Plan.Original, world, database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = snapshot.Close() })
	record.Plan.SnapshotSHA256 = digest
	hostEvidence, err := captureAPKRemovalHostEvidence(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = apkExecutionJSON(hostEvidence)
	if err != nil {
		t.Fatal(err)
	}
	record.OriginalHostSHA256 = apkTransitionDigest(raw)
	return host, record, snapshot, hostEvidence, original
}

func apkKeeperReleaseCreate(t *testing.T, name string) (string, *apkRemovalKeeperJournal, authenticatedAPKCandidate) {
	t.Helper()
	host, record, snapshot, hostEvidence, original := apkKeeperReleaseFixture(t, name)
	encoded, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(host, "var/backups/syswarden-apk-removals-v1", apkTransitionDigest(encoded))
	j, err := createAPKRemovalKeeperJournalWithRelease(t.Context(), host, path, record, snapshot, hostEvidence, &original)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return host, j, original
}

func TestAPKRemovalOriginalReleaseSurvivesSourceLossAndJournalReopen(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			host, j, original := apkKeeperReleaseCreate(t, name)
			record, err := os.ReadFile(filepath.Join(j.path, "original.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err = j.Close(); err != nil {
				t.Fatal(err)
			}
			if err = original.file.Close(); err != nil {
				t.Fatal(err)
			}
			if err = os.Remove(original.path); err != nil {
				t.Fatal(err)
			}
			if err = os.RemoveAll(filepath.Join(host, "opt/syswarden")); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				review, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), host, j.digest, original.keys)
				if err != nil || review == nil {
					t.Fatal("durable authentication failed", err)
				}
				if !review.OriginalReleaseAuthenticated || review.OriginalArtifactSHA256 != original.artifact.SHA256 || !review.RecoveryRequired || review.MutationAuthorized || review.RuntimeRulesRetained {
					t.Fatal("incorrect recovery boundary", review)
				}
			}
			// The observer's trust roots are independent of the saved manifest or journal.
			if review, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), host, j.digest, map[string]ed25519.PublicKey{}); err == nil || review != nil {
				t.Fatal("saved evidence invented release trust")
			}
			after, err := os.ReadFile(filepath.Join(j.path, "original.json"))
			if err != nil || !bytes.Equal(record, after) {
				t.Fatal("original journal changed", err)
			}
			if _, err = os.Lstat(filepath.Join(host, "opt/syswarden")); !os.IsNotExist(err) {
				t.Fatal("inspection restored runtime", err)
			}
		})
	}
}

func TestAPKRemovalOriginalReleaseRefusesMismatchedInputsBeforePublication(t *testing.T) {
	for _, kind := range []string{"signature", "untrusted", "archive", "archive-link", "archive-mode", "version", "identity", "registration", "cli", "core", "tui", "signatures", "descriptor", "duplicate-descriptor", "missing-descriptor", "payload-mode", "payload-size", "cancelled", "nil-context", "legacy-claim"} {
		t.Run(kind, func(t *testing.T) {
			host, record, snapshot, hostEvidence, original := apkKeeperReleaseFixture(t, "syswarden-base")
			ctx := t.Context()
			switch kind {
			case "signature":
				original.signature = bytes.Repeat([]byte("x"), len(original.signature))
				record.OriginalRelease.SignatureSHA256 = apkTransitionDigest(original.signature)
			case "untrusted":
				original.keys = map[string]ed25519.PublicKey{}
			case "archive":
				if _, err := original.file.WriteAt([]byte{0}, 0); err != nil {
					t.Fatal(err)
				}
			case "archive-link":
				if err := os.Link(original.path, original.path+".linked"); err != nil {
					t.Fatal(err)
				}
			case "archive-mode":
				if err := original.file.Chmod(0644); err != nil { // #nosec G302 -- [0644] Expose the original release archive to test refusal before publication.
					t.Fatal(err)
				}
			case "version":
				record.OriginalRelease.Version = "v5.00.2"
			case "identity":
				record.Plan.Original.Selected.PackageName = "syswarden"
			case "registration":
				record.Plan.Original.Selected.APKChecksum = apkRemovalTestChecksum
			case "cli":
				record.Plan.Original.CLISHA256 = strings.Repeat("f", 64)
			case "core", "tui", "signatures", "descriptor":
				name := map[string]string{"core": "bin/syswarden-core", "tui": "bin/syswarden-tui", "signatures": "signatures.json", "descriptor": "activation-contract-v1.json"}[kind]
				for i := range record.OriginalPayload.Files {
					if record.OriginalPayload.Files[i].Path == name {
						record.OriginalPayload.Files[i].SHA256 = strings.Repeat("f", 64)
					}
				}
			case "duplicate-descriptor":
				record.OriginalPayload.Files = append(record.OriginalPayload.Files, record.OriginalPayload.Files[len(record.OriginalPayload.Files)-1])
			case "missing-descriptor":
				for i, e := range record.OriginalPayload.Files {
					if e.Path == "activation-contract-v1.json" {
						record.OriginalPayload.Files = append(record.OriginalPayload.Files[:i], record.OriginalPayload.Files[i+1:]...)
						break
					}
				}
			case "payload-mode":
				record.OriginalPayload.Files[0].Identity.Mode ^= 0001
			case "payload-size":
				record.OriginalPayload.Files[0].Identity.Size++
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-context":
				ctx = nil
			case "legacy-claim":
				record.Schema = apkRemovalKeeperHostJournalSchema
			}
			raw, err := apkExecutionJSON(record.OriginalPayload)
			if err != nil {
				t.Fatal(err)
			}
			record.OriginalPayloadSHA256 = apkTransitionDigest(raw)
			path := filepath.Join(host, "var/backups/syswarden-apk-removals-v1", "refused")
			if j, err := createAPKRemovalKeeperJournalWithRelease(ctx, host, path, record, snapshot, hostEvidence, &original); err == nil || j != nil {
				t.Fatal("invalid original accepted", kind)
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("invalid authentication published custody", err)
			}
		})
	}
}

func TestAPKRemovalOriginalReleaseRejectsInterruptedOrAlteredCustody(t *testing.T) {
	for _, kind := range []string{"missing-manifest", "missing-signature", "missing-archive", "changed-archive", "replacement-with-foreign-leaf", "pending", "foreign-leaf", "hardlink", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			host, j, original := apkKeeperReleaseCreate(t, "syswarden-base")
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(j.path, apkRemovalReleaseArchive)
			var err error
			switch kind {
			case "missing-manifest":
				err = os.Remove(filepath.Join(j.path, apkRemovalReleaseManifest))
			case "missing-signature":
				err = os.Remove(filepath.Join(j.path, apkRemovalReleaseSignature))
			case "missing-archive":
				err = os.Remove(file)
			case "changed-archive":
				err = os.Chmod(file, 0600)
				if err == nil {
					err = os.WriteFile(file, []byte("interrupted archive"), 0600)
				}
				if err == nil {
					err = os.Chmod(file, 0400)
				}
			case "replacement-with-foreign-leaf":
				var raw []byte
				raw, err = readSystemTestFileAt(j.path, apkRemovalReleaseArchive)
				if err == nil {
					err = os.Rename(file, file+".prior")
				}
				if err == nil {
					err = writeSystemTestFileAt(j.path, apkRemovalReleaseArchive, raw, 0400)
				}
			case "pending":
				err = os.WriteFile(filepath.Join(j.path, ".original.json.pending"), []byte("partial"), 0400)
			case "foreign-leaf":
				err = os.WriteFile(filepath.Join(j.path, "recovery-complete.json"), []byte("{}\n"), 0400)
			case "hardlink":
				err = os.Link(file, file+".linked")
			case "symlink":
				err = os.Rename(file, file+".prior")
				if err == nil {
					err = os.Symlink(file+".prior", file)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if review, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), host, j.digest, original.keys); err == nil || review != nil {
				t.Fatal("incomplete recovery accepted", kind)
			}
		})
	}
}

func TestAPKRemovalOriginalReleaseDoesNotPromoteLegacyCustody(t *testing.T) {
	host, j := apkKeeperHostFixture(t, "syswarden-base")
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	review, err := inspectAPKRemovalRecoveryAt(t.Context(), host, j.digest)
	if err != nil {
		t.Fatal(err)
	}
	if review.OriginalReleaseAuthenticated || review.OriginalArtifactSHA256 != "" || !review.RecoveryRequired {
		t.Fatal("legacy evidence promoted", review)
	}
}

// A separate observer process receives public keys, a journal digest and a
// private fixture root only. No journal, payload or original archive descriptor
// crosses exec, and no test package is installed or executed.
func TestAPKRemovalOriginalReleaseFreshObserver(t *testing.T) {
	const marker = "SYSWARDEN_TEST_APK_ORIGINAL_OBSERVER"
	type input struct {
		Host, Digest, Archive string
		Keys                  map[string]ed25519.PublicKey
		Reject                bool
	}
	if raw := os.Getenv(marker); raw != "" {
		var value input
		if err := json.Unmarshal([]byte(raw), &value); err != nil {
			t.Fatal(err)
		}
		review, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), value.Host, value.Digest, value.Keys)
		if value.Reject {
			if err == nil || review != nil {
				t.Fatal("fresh observer accepted untrusted original")
			}
		} else if err != nil || review == nil || !review.OriginalReleaseAuthenticated || review.OriginalArtifactSHA256 != value.Archive || !review.RecoveryRequired || review.MutationAuthorized {
			t.Fatal("fresh observer boundary failed", review, err)
		}
		fmt.Println("APK_ORIGINAL_FRESH_OBSERVER_VERIFIED")
		return
	}
	host, j, original := apkKeeperReleaseCreate(t, "syswarden-base")
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if err := original.file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(original.path); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(host, "opt/syswarden")); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, reject := range []bool{false, true} {
		value := input{host, j.digest, original.artifact.SHA256, original.keys, reject}
		if reject {
			value.Keys = map[string]ed25519.PublicKey{}
		}
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		// #nosec G204 -- Execute only this test binary's fixed read-only observer against its private fixture.
		command := exec.CommandContext(ctx, executable, "-test.run=^TestAPKRemovalOriginalReleaseFreshObserver$")
		command.Env = append(os.Environ(), marker+"="+string(raw))
		output, err := command.CombinedOutput()
		cancel()
		if err != nil || !bytes.Contains(output, []byte("APK_ORIGINAL_FRESH_OBSERVER_VERIFIED")) {
			t.Fatalf("fresh observer failed: %v %s", err, output)
		}
	}
}
