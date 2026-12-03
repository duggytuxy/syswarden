//go:build linux

package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"syswarden-cli/config"
)

func apkRemovalStoredFixture(t *testing.T, name string) (string, string, string) {
	t.Helper()
	host := t.TempDir()
	if err := chmodSystemTestPathAt(host, ".", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(host, "var/backups"), 0700); err != nil {
		t.Fatal(err)
	}
	s, err := openAPKRemovalStore(t.Context(), host, true)
	if err != nil {
		t.Fatal(err)
	}
	record, snapshot := apkKeeperJournalFixture(t, name)
	raw, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	digest := apkTransitionDigest(raw)
	path := filepath.Join(s.paths[3], digest)
	j, err := createAPKRemovalKeeperJournal(t.Context(), path, record, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	return host, digest, path
}

func TestAPKRemovalPublicRecoveryReadOnly(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			host, digest, path := apkRemovalStoredFixture(t, name)
			before, err := readSystemTestFileAt(path, "original.json")
			if err != nil {
				t.Fatal(err)
			}
			review, err := inspectAPKRemovalRecoveryAt(t.Context(), host, digest)
			if err != nil || review == nil {
				t.Fatal("public recovery inspection failed", err)
			}
			if review.PackageName != name || review.OriginalSHA256 != digest || !review.RecoveryRequired || review.MutationAuthorized || review.KeeperLossObserved {
				t.Fatal("inspection changed recovery authority", review)
			}
			after, err := readSystemTestFileAt(path, "original.json")
			if err != nil || string(before) != string(after) {
				t.Fatal("original evidence changed", err)
			}
			names, err := os.ReadDir(path)
			if err != nil || len(names) != 2 {
				t.Fatal("inspection wrote evidence", err)
			}
		})
	}
}

func TestAPKRemovalPublicRecoveryRefusesAmbiguousCustody(t *testing.T) {
	for _, kind := range []string{"bad-digest", "wrong-digest", "extra", "pending", "missing", "child-symlink", "ancestor-symlink", "store-mode", "busy"} {
		t.Run(kind, func(t *testing.T) {
			host, digest, path := apkRemovalStoredFixture(t, "syswarden-base")
			var err error
			switch kind {
			case "bad-digest":
				digest = "../" + digest
			case "wrong-digest":
				digest = strings.Repeat("b", 64)
			case "extra", "pending":
				err = os.WriteFile(filepath.Join(path, map[string]string{"extra": "complete.json", "pending": ".original.pending"}[kind]), []byte("{}\n"), 0400)
			case "missing":
				err = os.Remove(filepath.Join(path, "original.snapshot"))
			case "child-symlink":
				err = os.Rename(path, path+".saved")
				if err == nil {
					err = os.Symlink(path+".saved", path)
				}
			case "ancestor-symlink":
				p := filepath.Join(host, "var")
				err = os.Rename(p, p+".saved")
				if err == nil {
					err = os.Symlink(p+".saved", p)
				}
			case "store-mode":
				err = chmodSystemTestPathAt(host, strings.TrimPrefix(config.APKRemovalRecoveryRoot, "/"), 0755)
			case "busy":
				var j *apkRemovalKeeperJournal
				j, err = reopenAPKRemovalKeeperJournal(t.Context(), path, digest)
				if err == nil {
					defer j.Close()
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if review, err := inspectAPKRemovalRecoveryAt(t.Context(), host, digest); err == nil || review != nil {
				t.Fatal("ambiguous evidence admitted", review, err)
			}
		})
	}
}

func TestAPKRemovalPublicStoreRetainsAncestorIdentity(t *testing.T) {
	host, _, _ := apkRemovalStoredFixture(t, "syswarden-base")
	s, err := openAPKRemovalStore(t.Context(), host, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	path := filepath.Join(host, "var")
	if err = os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err = s.Revalidate(t.Context()); err == nil {
		t.Fatal("replaced ancestor accepted")
	}
}

func TestAPKRemovalPublicStoreSerializesOriginalPublication(t *testing.T) {
	host := t.TempDir()
	if err := os.MkdirAll(filepath.Join(host, "var/backups"), 0700); err != nil {
		t.Fatal(err)
	}
	first, err := openAPKRemovalStore(t.Context(), host, true)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := openAPKRemovalStore(t.Context(), host, false)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err = first.claimEmpty(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err = second.claimEmpty(t.Context()); err == nil {
		t.Fatal("two keepers claimed the same empty store")
	}
	if err = os.WriteFile(filepath.Join(first.paths[3], ".pending"), []byte("incomplete"), 0400); err != nil {
		t.Fatal(err)
	}
	if err = first.Close(); err != nil {
		t.Fatal(err)
	}
	if err = second.claimEmpty(t.Context()); err == nil {
		t.Fatal("partial prior publication admitted another bridge")
	}
}
