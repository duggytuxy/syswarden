//go:build linux

package system

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func snapshotRetirementFixture(t *testing.T) (string, *os.Root, map[string][]byte) {
	t.Helper()
	base := t.TempDir()
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	for _, name := range []string{"ui", "backups"} {
		if err := root.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	content := map[string][]byte{"data.json": []byte(`{"sequence":3}`), "metrics_24h.json": []byte(`[{"count":2}]`)}
	for name, wire := range content {
		file, err := root.OpenFile("ui/"+name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(wire); err != nil {
			t.Fatal(err)
		}
		var birth unix.Statx_t
		if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_INO|unix.STATX_BTIME, &birth); err != nil || birth.Mask&unix.STATX_BTIME == 0 {
			t.Fatal("fixture creation identity unavailable", err)
		}
		kind := "dashboard"
		if name == "metrics_24h.json" {
			kind = "metrics"
		}
		marker := fmt.Sprintf("SYSWARDEN_SNAPSHOT_ORIGIN_V1\nkind=%s\ninode=%d\nbirth_sec=%d\nbirth_nsec=%d\nsha256=%x\n", kind, birth.Ino, birth.Btime.Sec, birth.Btime.Nsec, sha256.Sum256(wire))
		if err := unix.Fsetxattr(int(file.Fd()), productSnapshotOriginAttribute, []byte(marker), unix.XATTR_CREATE); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return base, root, content
}

func TestUISnapshotRetirementPreservesOriginalDirectoryAndContent(t *testing.T) {
	base, root, content := snapshotRetirementFixture(t)
	before, err := root.Stat("ui")
	if err != nil {
		t.Fatal(err)
	}
	backup, err := retireAttestedDirectory(base, "ui", filepath.Join(base, "backups"), "ui-snapshots", func() error { return nil }, inspectProductSnapshotDirectory, unix.Renameat2)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(backup)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("original snapshot directory was not retained", err)
	}
	retained, err := os.OpenRoot(backup)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = retained.Close() }()
	for name, wire := range content {
		got, err := retained.ReadFile(name)
		if err != nil || !bytes.Equal(got, wire) {
			t.Fatal("private snapshot content changed", name, err)
		}
	}
	if _, err := root.Lstat("ui"); !os.IsNotExist(err) {
		t.Fatal("active snapshots remained", err)
	}
}

func TestUISnapshotRetirementRefusesUnprovenSharedOrChangedFiles(t *testing.T) {
	for _, scenario := range []string{"unmarked", "modified", "copied-marker", "extra", "hardlink", "symlink", "mode", "changed-before-move"} {
		t.Run(scenario, func(t *testing.T) {
			base, root, content := snapshotRetirementFixture(t)
			name := "ui/data.json"
			file, err := root.Open(name)
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "unmarked":
				err = unix.Fremovexattr(int(file.Fd()), productSnapshotOriginAttribute)
			case "modified":
				content["data.json"] = []byte(`{"operator":true}`)
				err = root.WriteFile(name, content["data.json"], 0600)
			case "copied-marker":
				var marker [512]byte
				var size int
				size, err = unix.Fgetxattr(int(file.Fd()), productSnapshotOriginAttribute, marker[:])
				if err == nil {
					err = root.Rename(name, "original")
				}
				if err == nil {
					err = root.WriteFile(name, content["data.json"], 0600)
				}
				if err == nil {
					var replacement *os.File
					replacement, err = root.Open(name)
					if err == nil {
						err = unix.Fsetxattr(int(replacement.Fd()), productSnapshotOriginAttribute, marker[:size], unix.XATTR_CREATE)
						_ = replacement.Close()
					}
				}
			case "extra":
				err = root.WriteFile("ui/operator.conf", []byte("keep"), 0600)
			case "hardlink":
				err = root.Link(name, "operator-link")
			case "symlink":
				err = root.Rename(name, "original")
				if err == nil {
					err = root.Symlink("../original", name)
				}
			case "mode":
				err = root.Chmod(name, 0644) // #nosec G302 -- [0644] Make a UI snapshot public to test refusal of untrusted metadata.
			}
			_ = file.Close()
			if err != nil {
				t.Fatal(err)
			}
			checks := 0
			guard := func() error {
				checks++
				if scenario == "changed-before-move" && checks == 2 {
					return root.WriteFile("ui/operator.conf", []byte("keep"), 0600)
				}
				return nil
			}
			if _, err := retireAttestedDirectory(base, "ui", filepath.Join(base, "backups"), "ui-snapshots", guard, inspectProductSnapshotDirectory, unix.Renameat2); err == nil {
				t.Fatal("unproven snapshot inventory was retired")
			}
			if _, err := root.Lstat("ui"); err != nil {
				t.Fatal("active directory changed on refusal", err)
			}
			got, err := root.ReadFile(name)
			if err != nil || !bytes.Equal(got, content["data.json"]) {
				t.Fatal("snapshot data changed on refusal", err)
			}
		})
	}
}

func TestEmptyUISnapshotDirectoryRetirementIsBoundedAndRetryable(t *testing.T) {
	for _, kind := range []string{"empty", "absent", "file", "nested", "symlink", "unsafe-mode", "initial-guard", "final-guard", "late-file", "substitution"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			root := feedOriginTestRoot(t, base)
			if kind != "absent" {
				if err := root.Mkdir("ui", 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := root.Mkdir("administrator", 0700); err != nil {
				t.Fatal(err)
			}
			if err := root.WriteFile("administrator/keep", []byte("preserve\n"), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "file":
				err = root.WriteFile("ui/keep", []byte("preserve\n"), 0600)
			case "nested":
				err = root.Mkdir("ui/custom", 0700)
			case "symlink":
				err = root.Remove("ui")
				if err == nil {
					err = root.Symlink("administrator", "ui")
				}
			case "unsafe-mode":
				err = root.Chmod("ui", 0770) // #nosec G302 -- [0770] Make the empty UI directory group-writable to test unsafe mode rejection.
			}
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			denied := errors.New("removal guard refused")
			guard := func() error {
				calls++
				if kind == "initial-guard" || kind == "final-guard" && calls == 2 {
					return denied
				}
				if calls == 2 {
					if kind == "late-file" {
						return root.WriteFile("ui/keep", []byte("preserve\n"), 0600)
					}
					if kind == "substitution" {
						if err := root.Rename("ui", "original-ui"); err != nil {
							return err
						}
						return root.Mkdir("ui", 0700)
					}
				}
				return nil
			}
			err = retireEmptyProductSnapshotDirectory(filepath.Join(base, "ui"), systemTestUID(t), systemTestGID(t), guard)
			if kind == "empty" || kind == "absent" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := root.Lstat("ui"); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("empty active snapshot root remains", err)
				}
				if err := retireEmptyProductSnapshotDirectory(filepath.Join(base, "ui"), systemTestUID(t), systemTestGID(t), func() error { return nil }); err != nil {
					t.Fatal("retry failed", err)
				}
			} else {
				if err == nil {
					t.Fatal("unsafe snapshot retirement succeeded")
				}
				if _, err := root.Lstat("ui"); err != nil {
					t.Fatal("refusal lost original or substituted state", err)
				}
				if kind == "file" || kind == "late-file" {
					if wire, err := root.ReadFile("ui/keep"); err != nil || string(wire) != "preserve\n" {
						t.Fatal("unrelated snapshot content changed", err)
					}
				}
				if kind == "substitution" {
					if _, err := root.Lstat("original-ui"); err != nil {
						t.Fatal("original directory lost", err)
					}
				}
				if (kind == "initial-guard" || kind == "final-guard") && !errors.Is(err, denied) {
					t.Fatal("guard failure lost", err)
				}
			}
			if wire, err := root.ReadFile("administrator/keep"); err != nil || string(wire) != "preserve\n" {
				t.Fatal("unrelated administrator state changed", err)
			}
		})
	}
}
