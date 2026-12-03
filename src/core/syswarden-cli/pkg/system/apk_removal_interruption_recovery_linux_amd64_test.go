//go:build linux && amd64

package system

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"syswarden-cli/pkg/preparationdebt"
)

func TestAPKPreparationInterruptionPlanSeparatesBootAndActions(t *testing.T) {
	const oldBoot = "11111111-2222-3333-4444-555555555555"
	const newBoot = "22222222-3333-4444-5555-666666666666"
	initial := preparationdebt.InterruptionReview{
		Stage: preparationdebt.InterruptionCommitRecordOnly, CommitSHA256: strings.Repeat("c", 64),
		IntentSHA256: strings.Repeat("1", 64), OriginalBootID: oldBoot, GatePresent: true, HeadRaw: []byte("first"),
	}
	first, err := apkPreparationInterruptionPlan(&initial, newBoot)
	if err != nil || !validSHA256(first.ApprovalSHA256) || len(first.Actions) != 3 {
		t.Fatal(first, err)
	}
	for _, test := range []struct {
		name     string
		boot     string
		change   func(*preparationdebt.InterruptionReview)
		eligible bool
	}{
		{"old boot", oldBoot, func(*preparationdebt.InterruptionReview) {}, false},
		{"run name", newBoot, func(r *preparationdebt.InterruptionReview) { r.ProtocolPresent = true }, false},
		{"active", newBoot, func(r *preparationdebt.InterruptionReview) { r.ActivePresent = true }, false},
		{"intent", newBoot, func(r *preparationdebt.InterruptionReview) { r.Stage = preparationdebt.InterruptionIntentArchived }, false},
		{"gate disappeared", newBoot, func(r *preparationdebt.InterruptionReview) { r.GatePresent = false }, true},
		{"commit linked", newBoot, func(r *preparationdebt.InterruptionReview) { r.Stage = preparationdebt.InterruptionCommitLinked }, true},
		{"replaced archive", newBoot, func(r *preparationdebt.InterruptionReview) { r.ArchiveIdentity.Inode++ }, true},
		{"changed tail", newBoot, func(r *preparationdebt.InterruptionReview) { r.HeadRaw = []byte("changed") }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			current := initial
			test.change(&current)
			p, err := apkPreparationInterruptionPlan(&current, test.boot)
			if err != nil || (p.ApprovalSHA256 != "") != test.eligible || p.ApprovalSHA256 == first.ApprovalSHA256 {
				t.Fatal(p, err)
			}
		})
	}
}

func TestAPKPreparationRecoveryPreservesChangedGate(t *testing.T) {
	for _, kind := range []string{"exact", "replaced-inode", "changed-content", "foreign-link"} {
		t.Run(kind, func(t *testing.T) {
			host := t.TempDir()
			parent := filepath.Join(host, apkTransitionGateDirectory)
			if err := os.MkdirAll(parent, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(parent, apkRemovalGateName)
			body := []byte("private inert gate fixture\n")
			if err := writeSystemTestFileAt(parent, apkRemovalGateName, body, 0755); err != nil {
				t.Fatal(err)
			}
			if err := chmodSystemTestPathAt(parent, apkRemovalGateName, 0755); err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			r := &preparationdebt.InterruptionReview{GatePresent: true, Gate: preparationdebt.InterruptionGate{Path: apkTransitionGateDirectory + "/" + apkRemovalGateName, Identity: preparationdebt.Identity(apkRemovalHostIdentity(info)), Content: body}}
			for _, name := range []string{".", "etc", "etc/apk", apkTransitionGateDirectory} {
				info, err := os.Lstat(filepath.Join(host, name))
				if err != nil {
					t.Fatal(err)
				}
				r.GateParents = append(r.GateParents, preparationdebt.InterruptionPath{Path: name, Identity: preparationdebt.Identity(apkRetirementDirectoryIdentity(info))})
			}
			sentinel := filepath.Join(parent, "administrator-hook")
			if err := writeSystemTestFileAt(parent, "administrator-hook", body, 0755); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "replaced-inode", "foreign-link":
				if err := os.Rename(path, filepath.Join(parent, "old")); err != nil {
					t.Fatal(err)
				}
				if kind == "replaced-inode" {
					if err := writeSystemTestFileAt(parent, apkRemovalGateName, body, 0755); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Symlink(sentinel, path); err != nil {
					t.Fatal(err)
				}
			case "changed-content":
				if err := writeSystemTestFileAt(parent, apkRemovalGateName, []byte("different\n"), 0755); err != nil {
					t.Fatal(err)
				}
			}
			err = removeAPKPreparationRecoveryGate(t.Context(), host, r)
			if (err == nil) != (kind == "exact") {
				t.Fatal(kind, err)
			}
			_, err = os.Lstat(path)
			if (err == nil) == (kind == "exact") {
				t.Fatal("gate removal differed from original identity", err)
			}
			if got, err := readSystemTestFileAt(parent, "administrator-hook"); err != nil || !bytes.Equal(got, body) {
				t.Fatal("administrator hook changed", err)
			}
		})
	}
}

func TestAPKPreparationRecoveryRequiresCurrentRestoredImages(t *testing.T) {
	host := t.TempDir()
	r := &preparationdebt.InterruptionReview{}
	for i, name := range []string{qualificationPackageCLIPath, "opt/syswarden/bin/syswarden-tui", nativeActivationCorePath, "etc/apk/world", "lib/apk/db/installed"} {
		path := filepath.Join(host, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0750)
		if i >= 3 {
			mode = 0644
		}
		data := []byte("inert fixture " + name)
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		f := preparationdebt.InterruptionFile{Path: name, Identity: preparationdebt.Identity(apkRemovalHostIdentity(info)), SHA256: apkTransitionDigest(data)}
		switch i {
		case 3:
			r.World = f
		case 4:
			r.Database = f
		default:
			r.Images = append(r.Images, f)
		}
	}
	if err := checkAPKPreparationRestoredFiles(t.Context(), host, r); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(host, r.Images[0].Path)
	if err := chmodSystemTestPathAt(host, r.Images[0].Path, 0640); err != nil {
		t.Fatal(err)
	}
	if err := checkAPKPreparationRestoredFiles(t.Context(), host, r); err == nil {
		t.Fatal("incomplete executable restoration accepted")
	}
	info, err := os.Stat(image)
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatal("recovery rewrote an ambiguous image", err)
	}
}

func TestAPKPreparationRecoveryAppendsOnlyExactCheckpoint(t *testing.T) {
	if !apkRemovalRepositoryTestRoot(t) {
		return
	}
	intent, commit := strings.Repeat("1", 64), strings.Repeat("c", 64)
	first, err := preparationdebt.CanonicalBytes(preparationdebt.Head{Schema: preparationdebt.HeadSchema, Sequence: 1, Entry: 1, Operation: "intent", RecordSHA256: intent})
	if err != nil {
		t.Fatal(err)
	}
	second, err := preparationdebt.CanonicalBytes(preparationdebt.Head{Schema: preparationdebt.HeadSchema, Sequence: 2, Entry: 1, Operation: "commit", PreviousSHA256: preparationdebt.Digest(first), RecordSHA256: commit})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"append", "torn", "foreign-checkpoint", "wrong-inode", "changed-tail", "wrong-stage"} {
		t.Run(kind, func(t *testing.T) {
			directory := t.TempDir()
			catalog, err := openExistingPinnedServiceDirectory(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer catalog.close()
			before := first
			if kind == "torn" {
				before = append(bytes.Clone(first), second[:3]...)
			}
			path := filepath.Join(directory, "head.log")
			if err := os.WriteFile(path, before, 0400); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			r := &preparationdebt.InterruptionReview{Stage: preparationdebt.InterruptionCommitRecordOnly, IntentSHA256: intent, CommitSHA256: commit, HeadRaw: first, NextHeadRaw: second, HeadIdentity: preparationdebt.Identity(apkRemovalHostIdentity(info))}
			switch kind {
			case "foreign-checkpoint":
				r.NextHeadRaw = []byte("foreign")
			case "wrong-inode":
				r.HeadIdentity.Inode++
			case "changed-tail":
				r.HeadRaw = []byte("other tail")
			case "wrong-stage":
				r.Stage = preparationdebt.InterruptionCommitLinked
			}
			err = appendAPKPreparationCommitHead(t.Context(), catalog, r)
			if (err == nil) != (kind == "append") {
				t.Fatal(kind, err)
			}
			want := before
			if kind == "append" {
				want = append(bytes.Clone(first), second...)
				if err := appendAPKPreparationCommitHead(t.Context(), catalog, r); err == nil {
					t.Fatal("repeated append accepted")
				}
			}
			got, err := readSystemTestFileAt(directory, "head.log")
			if err != nil || !bytes.Equal(got, want) {
				t.Fatal("checkpoint bytes differ", err)
			}
		})
	}
}
