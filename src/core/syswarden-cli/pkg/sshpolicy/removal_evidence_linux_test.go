//go:build linux

package sshpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func acceptedSSHRemovalFixture(t *testing.T) (*inventoryFixture, sshRestoredRetirement) {
	t.Helper()
	x, terminal := acceptedRuntimeRetirementFixture(t)
	wire, err := json.Marshal(terminal)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.journal.writeRecord(sshRestorationAcceptedName, wire); err != nil {
		t.Fatal(err)
	}
	if err := x.journal.Close(); err != nil {
		t.Fatal(err)
	}
	owner := fixtureOwner(t, x.f)
	if err := retireSSHRestoredTransaction(t.Context(), x.f.root, os.Geteuid(), owner.Instance, x.plan.summary.PlanSHA256, x.deps.parserDigest, x.run, x.deps.checkParser, sshProvisionDefaults()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(x.f.path("/var/backups"), 0700); err != nil {
		t.Fatal(err)
	}
	parent, err := openSSHStateParent(x.f.root, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	image, err := readSSHPrivateChild(parent, sshRestoredPrefix+owner.Instance+".intent.json", os.Geteuid(), maxSSHOwnerBytes)
	if err != nil {
		t.Fatal(err)
	}
	record, err := decodeSSHRestoredRetirement(image.data, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	return x.f, record
}

func TestSSHRemovalRelocationPreservesAllOriginalInodesAndOperatorFiles(t *testing.T) {
	parallelSSHFixture(t)
	f, record := acceptedSSHRemovalFixture(t)
	for _, name := range []string{IntentPath, sshAccessAuthorityPath, sshRestoredAccessAuthorityPath} {
		f.write(name, "administrator provisioned public declaration\n")
	}
	main, err := os.ReadFile(f.path(MainPath))
	if err != nil {
		t.Fatal(err)
	}
	f.write("/var/backups/syswarden-retired-v1/another-owner", "preserve another backup")
	sources, err := sshRemovalSources(record)
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]os.FileInfo{}
	for name, source := range sources {
		info, err := os.Stat(f.path(source))
		if err != nil {
			t.Fatal(err)
		}
		before[name] = info
	}
	result, err := retireSSHRemovalEvidence(t.Context(), f.root, os.Geteuid(), func() error { return nil }, sshProvisionDefaults())
	if err != nil || !result.EvidenceRetired || len(result.BackupPaths) != 1 || len(result.OperatorPaths) != 3 {
		t.Fatal(result, err)
	}
	for name, source := range sources {
		if _, err := os.Lstat(f.path(source)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("active source remains", source, err)
		}
		after, err := os.Stat(f.path(result.BackupPaths[0] + "/" + name))
		if err != nil || !os.SameFile(before[name], after) {
			t.Fatal("archive inode was replaced", name, err)
		}
	}
	// The product state directory may now disappear. Historical owner receipts
	// retain their original exact bytes and do not claim the new parent inode.
	if err := os.Remove(f.path(sshStateParent)); err != nil {
		t.Fatal(err)
	}
	archives, operators, err := inspectSSHRemovalEvidence(t.Context(), f.root, os.Geteuid())
	if err != nil || len(archives) != 1 || !archives[0].completed || len(operators) != 3 {
		t.Fatal(err)
	}
	if err := closeSSHRemovalArchives(archives); err != nil {
		t.Fatal(err)
	}
	retried, err := retireSSHRemovalEvidence(t.Context(), f.root, os.Geteuid(), func() error { return nil }, sshProvisionDefaults())
	if err != nil || !reflect.DeepEqual(result, retried) {
		t.Fatal(retried, err)
	}
	after, err := os.ReadFile(f.path(MainPath))
	if err != nil || !bytes.Equal(main, after) {
		t.Fatal("SSH configuration changed", err)
	}
	if got, err := os.ReadFile(f.path("/var/backups/syswarden-retired-v1/another-owner")); err != nil || string(got) != "preserve another backup" {
		t.Fatal("unrelated backup changed", err)
	}
}

func TestSSHRemovalRelocationResumesEveryRenameBoundary(t *testing.T) {
	parallelSSHFixture(t)
	for boundary := 1; boundary <= 6; boundary++ {
		t.Run(strconv.Itoa(boundary), func(t *testing.T) {
			f, record := acceptedSSHRemovalFixture(t)
			fault := errors.New("synthetic post-rename interruption")
			ops := sshProvisionDefaults()
			rename := ops.rename
			calls := 0
			ops.rename = func(a int, b string, c int, d string, e uint) error {
				calls++
				if err := rename(a, b, c, d, e); err != nil {
					return err
				}
				if calls == boundary {
					return fault
				}
				return nil
			}
			if _, err := retireSSHRemovalEvidence(t.Context(), f.root, os.Geteuid(), func() error { return nil }, ops); !errors.Is(err, fault) {
				t.Fatal(err)
			}
			result, err := retireSSHRemovalEvidence(t.Context(), f.root, os.Geteuid(), func() error { return nil }, sshProvisionDefaults())
			if err != nil || !result.EvidenceRetired {
				t.Fatal(result, err)
			}
			sources, _ := sshRemovalSources(record)
			for name, source := range sources {
				if _, err := os.Stat(f.path(source)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal(name, err)
				}
			}
		})
	}
}

func TestSSHRemovalRefusesAmbiguityAndChangedEvidenceBeforeMoves(t *testing.T) {
	parallelSSHFixture(t)
	for _, scenario := range []string{"active-journal", "missing-completion", "changed-history", "extra-history", "include-backup", "capsule-collision", "orphan-candidate", "guard", "file-only"} {
		t.Run(scenario, func(t *testing.T) {
			f, record := acceptedSSHRemovalFixture(t)
			sources, _ := sshRemovalSources(record)
			guard := func() error { return nil }
			switch scenario {
			case "active-journal":
				f.write(sshStateParent+"/"+sshStateName, "ambiguous administrator content")
			case "missing-completion":
				if err := os.Remove(f.path(sshStateParent + "/" + record.name(".complete.json"))); err != nil {
					t.Fatal(err)
				}
			case "changed-history":
				f.write(sshStateParent+"/"+record.name("")+"/"+sshRestorationAcceptedName, "{}")
			case "extra-history":
				f.write(sshStateParent+"/"+record.name("")+"/administrator-file", "preserve")
			case "include-backup":
				f.write(MainPath, "Include "+sshRemovalBackupParent+"/*.conf\n")
			case "capsule-collision":
				f.write(sshRemovalBackupParent+"/"+sshRemovalBackupPrefix+record.Instance+"/administrator-file", "preserve")
			case "orphan-candidate":
				f.write("/etc/ssh/.syswarden-ssh-main-"+strings.Repeat("f", 64), "preserve")
			case "guard":
				guard = func() error { return errors.New("synthetic durable barrier loss") }
			case "file-only":
				record.Schema = 1
				wire, _ := json.Marshal(record)
				f.write(sshStateParent+"/"+record.name(".intent.json"), string(wire))
				f.write(sshStateParent+"/"+record.name(".complete.json"), string(wire))
			}
			if _, err := retireSSHRemovalEvidence(t.Context(), f.root, os.Geteuid(), guard, sshProvisionDefaults()); err == nil {
				t.Fatal("unsafe evidence relocated")
			}
			for _, source := range sources {
				if scenario == "missing-completion" && strings.HasSuffix(source, ".complete.json") {
					continue
				}
				if _, err := os.Stat(f.path(source)); err != nil {
					t.Fatal("refusal moved source", source, err)
				}
			}
		})
	}
}

func TestSSHRemovalCompletedCapsuleRejectsTamperingAndReplacement(t *testing.T) {
	parallelSSHFixture(t)
	for _, scenario := range []string{"changed-file", "same-bytes-new-inode", "extra-file", "lost-intent", "changed-completion", "capsule-inode"} {
		t.Run(scenario, func(t *testing.T) {
			f, record := acceptedSSHRemovalFixture(t)
			result, err := retireSSHRemovalEvidence(t.Context(), f.root, os.Geteuid(), func() error { return nil }, sshProvisionDefaults())
			if err != nil {
				t.Fatal(err)
			}
			capsule := result.BackupPaths[0]
			name := capsule + "/" + record.name(".owner.json")
			switch scenario {
			case "changed-file":
				f.write(name, "{}")
			case "same-bytes-new-inode":
				data, err := os.ReadFile(f.path(name))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(f.path(name), f.path(name+".old")); err != nil {
					t.Fatal(err)
				}
				f.write(name, string(data))
				if err := os.Remove(f.path(name + ".old")); err != nil {
					t.Fatal(err)
				}
			case "extra-file":
				f.write(capsule+"/administrator-file", "preserve")
			case "lost-intent":
				if err := os.Remove(f.path(capsule + "/" + sshRemovalIntentName)); err != nil {
					t.Fatal(err)
				}
			case "changed-completion":
				f.write(capsule+"/"+sshRemovalCompleteName, "{}")
			case "capsule-inode":
				if err := os.Rename(f.path(capsule), f.path(capsule+".old")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(f.path(capsule), 0700); err != nil {
					t.Fatal(err)
				}
			}
			archives, _, err := inspectSSHRemovalEvidence(t.Context(), f.root, os.Geteuid())
			_ = closeSSHRemovalArchives(archives)
			if err == nil {
				t.Fatal("changed private backup accepted")
			}
		})
	}
}

func TestSSHRemovalOperatorFilesArePreservationOnlyAndPrivate(t *testing.T) {
	for _, scenario := range []string{"empty", "public-enrollment", "group-readable", "symlink", "hardlink"} {
		t.Run(scenario, func(t *testing.T) {
			f := newInventoryFixture(t, includeDropIns)
			value := ""
			if scenario == "public-enrollment" {
				value = "expired public enrollment is still operator configuration"
			}
			f.write(IntentPath, value)
			switch scenario {
			case "group-readable":
				if err := f.chmod(IntentPath, 0640); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(f.path(IntentPath), f.path(IntentPath+".original")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path.Base(IntentPath)+".original", f.path(IntentPath)); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(f.path(IntentPath), f.path(IntentPath+".alias")); err != nil {
					t.Fatal(err)
				}
			}
			archives, operators, err := inspectSSHRemovalEvidence(t.Context(), f.root, os.Geteuid())
			_ = closeSSHRemovalArchives(archives)
			positive := scenario == "empty" || scenario == "public-enrollment"
			if (err == nil) != positive || positive && len(operators) != 1 {
				t.Fatal(operators, err)
			}
		})
	}
}

func TestSSHRemovalCapsuleCrossFilesystemRefusesCopy(t *testing.T) {
	f, record := acceptedSSHRemovalFixture(t)
	fault := unix.EXDEV
	ops := sshProvisionDefaults()
	calls := 0
	ops.rename = func(int, string, int, string, uint) error { calls++; return fault }
	if _, err := retireSSHRemovalEvidence(t.Context(), f.root, os.Geteuid(), func() error { return nil }, ops); !errors.Is(err, fault) || calls != 1 {
		t.Fatal(calls, err)
	}
	sources, _ := sshRemovalSources(record)
	for _, source := range sources {
		if _, err := os.Stat(f.path(source)); err != nil {
			t.Fatal("EXDEV copied or removed source", err)
		}
	}
}

func TestSSHRemovalRecordBindsOwnerAndBothOriginalReceipts(t *testing.T) {
	f, _ := acceptedSSHRemovalFixture(t)
	archives, _, err := inspectSSHRemovalEvidence(t.Context(), f.root, os.Geteuid())
	if err != nil || len(archives) != 1 {
		t.Fatal(err)
	}
	defer func() {
		if err := closeSSHRemovalArchives(archives); err != nil {
			t.Error(err)
		}
	}()
	original := archives[0].record
	wire, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"owner-bytes", "owner-inode", "intent-bytes", "complete-bytes", "receipt-mode", "receipt-group"} {
		t.Run(scenario, func(t *testing.T) {
			var changed sshRemovalRelocation
			if err := json.Unmarshal(wire, &changed); err != nil {
				t.Fatal(err)
			}
			name := changed.Archive.name(".owner.json")
			if scenario == "intent-bytes" || scenario == "receipt-mode" || scenario == "receipt-group" {
				name = changed.Archive.name(".intent.json")
			}
			if scenario == "complete-bytes" {
				name = changed.Archive.name(".complete.json")
			}
			image := changed.Images[name]
			switch scenario {
			case "owner-inode":
				image.State.Inode++
			case "receipt-mode":
				image.State.Mode = unix.S_IFREG | 0640
			case "receipt-group":
				image.State.GID++
			default:
				image.Digest = strings.Repeat("e", 64)
			}
			changed.Images[name] = image
			if err := changed.validate(os.Geteuid()); err == nil {
				t.Fatal("relocation record detached original evidence")
			}
		})
	}
}

func TestSSHRemovalStopsIfAdministratorIncludeReachesPrivateEvidence(t *testing.T) {
	parallelSSHFixture(t)
	f, _ := acceptedSSHRemovalFixture(t)
	original, err := os.ReadFile(f.path(MainPath))
	if err != nil {
		t.Fatal(err)
	}
	ops := sshProvisionDefaults()
	rename := ops.rename
	calls := 0
	ops.rename = func(a int, b string, c int, d string, e uint) error {
		if err := rename(a, b, c, d, e); err != nil {
			return err
		}
		calls++
		if calls == 1 {
			f.write(MainPath, "Include "+sshRemovalBackupParent+"/ssh-policy-*\n")
		}
		return nil
	}
	if _, err := retireSSHRemovalEvidence(t.Context(), f.root, os.Geteuid(), func() error { return nil }, ops); err == nil || calls != 1 {
		t.Fatal("continued after Include change", calls, err)
	}
	f.write(MainPath, string(original))
	result, err := retireSSHRemovalEvidence(t.Context(), f.root, os.Geteuid(), func() error { return nil }, sshProvisionDefaults())
	if err != nil || !result.EvidenceRetired {
		t.Fatal("verified interrupted move could not resume", result, err)
	}
}
