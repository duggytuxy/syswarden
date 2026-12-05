//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func apkHostRestoreDirectoryFixture(t *testing.T) *apkHostRestoreFixture {
	t.Helper()
	f := apkHostRestoreTestFixture(t, func(host string) {
		for _, name := range []string{"etc/syswarden/nested/deep", "etc/syswarden/empty"} {
			if err := os.MkdirAll(filepath.Join(host, name), 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(host, "etc/syswarden/nested/deep/policy.toml"), []byte("# retained nested administrator choice\n"), 0600); err != nil {
			t.Fatal(err)
		}
	})
	// Only this test-owned temporary tree is removed to reproduce native loss.
	if err := os.RemoveAll(filepath.Join(f.host, "etc/syswarden")); err != nil {
		t.Fatal(err)
	}
	return f
}

func apkAssertRestoredDirectoryTree(t *testing.T, f *apkHostRestoreFixture, r *apkRemovalHostRestorer) {
	t.Helper()
	f.assertOriginalFiles(t)
	current, err := captureAPKRemovalHostAttributes(t.Context(), f.host)
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]apkRemovalHostEntry{}
	for _, e := range current.Entries {
		rows[e.Path] = e
	}
	for _, original := range r.original.Entries {
		want := original
		if p, ok := r.applied[original.Path]; ok {
			want.Identity = p.Identity
		}
		if !reflect.DeepEqual(want, rows[original.Path]) {
			t.Fatal("restored tree differs", original.Path)
		}
	}
}

func TestAPKHostRestorationRecoversNestedDirectoriesBeforeFiles(t *testing.T) {
	f := apkHostRestoreDirectoryFixture(t)
	r := f.open(t, nil)
	if r.plan.Schema != "syswarden-apk-missing-host-restoration/v2" || len(r.plan.Directories) != 4 {
		t.Fatal("directory loss not separately reviewed", r.plan)
	}
	var order []string
	r.publish = func(a int, b string, c int, d string, flags uint) error {
		order = append(order, d)
		return unix.Renameat2(a, b, c, d, flags)
	}
	if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order[:4], []string{"syswarden", "empty", "nested", "deep"}) {
		t.Fatal("parents were not published first", order)
	}
	apkAssertRestoredDirectoryTree(t, f, r)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r = f.open(t, nil)
	if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err != nil {
		t.Fatal("completed reopen", err)
	}
	apkAssertRestoredDirectoryTree(t, f, r)
}

func TestAPKHostRestorationReviewRefusesIndependentlyReturnedDirectory(t *testing.T) {
	const directory = "etc/syswarden/empty"
	f := apkHostRestoreTestFixture(t, func(host string) {
		if err := mkdirSystemTestAt(host, directory, 0700); err != nil {
			t.Fatal(err)
		}
	})
	target := filepath.Join(f.host, directory)
	retained := filepath.Join(f.host, "retained-directory")
	if err := os.Rename(target, retained); err != nil {
		t.Fatal(err)
	}
	r := f.open(t, nil)
	if !reflect.DeepEqual(r.plan.Directories, []string{directory}) {
		t.Fatalf("unexpected directory plan: %v", r.plan.Directories)
	}
	if _, err := r.reviewCurrent(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(retained, target); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reviewCurrent(t.Context()); err == nil {
		t.Fatal("review accepted a directory returned independently of restoration")
	}
}

func TestAPKHostRestorationDirectoryCollisionPreservesAdministratorEntry(t *testing.T) {
	for _, kind := range []string{"directory", "regular-file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			f := apkHostRestoreDirectoryFixture(t)
			r := f.open(t, nil)
			target := filepath.Join(f.host, "etc/syswarden")
			r.publish = func(a int, b string, c int, d string, flags uint) error {
				if d != "syswarden" {
					t.Fatal("unexpected first publication", d)
				}
				switch kind {
				case "directory":
					if err := os.Mkdir(target, 0700); err != nil {
						t.Fatal(err)
					}
				case "regular-file":
					if err := os.WriteFile(target, []byte("administrator replacement\n"), 0600); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					if err := os.Symlink("administrator-target", target); err != nil {
						t.Fatal(err)
					}
				}
				return unix.Renameat2(a, b, c, d, flags)
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err == nil {
				t.Fatal("concurrent target replaced")
			}
			info, err := os.Lstat(target)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "directory":
				names, err := os.ReadDir(target)
				if err != nil || len(names) != 0 || !info.IsDir() {
					t.Fatal("administrator directory changed", err)
				}
			case "regular-file":
				raw, err := readSystemTestFileAt(f.host, "etc/syswarden")
				if err != nil || string(raw) != "administrator replacement\n" {
					t.Fatal("administrator file changed", err)
				}
			case "symlink":
				link, err := os.Readlink(target)
				if err != nil || link != "administrator-target" {
					t.Fatal("administrator link changed", err)
				}
			}
			if len(r.applied) != 0 {
				t.Fatal("collision recorded as applied")
			}
		})
	}
}

func TestAPKHostRestorationResumesPublishedDirectoryAfterInterruption(t *testing.T) {
	for _, at := range []string{"syswarden", "nested", "deep"} {
		t.Run(at, func(t *testing.T) {
			f := apkHostRestoreDirectoryFixture(t)
			r := f.open(t, nil)
			review := r.Review()
			r.publish = func(a int, b string, c int, d string, flags uint) error {
				if err := unix.Renameat2(a, b, c, d, flags); err != nil {
					return err
				}
				if d == at {
					return errors.New("injected interruption after directory publication")
				}
				return nil
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(review)); err == nil {
				t.Fatal("interruption was not observed")
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r = f.open(t, nil)
			if !bytes.Equal(review, r.Review()) {
				t.Fatal("recovery silently changed the approved plan")
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(review)); err != nil {
				t.Fatal("directory publication could not resume", err)
			}
			apkAssertRestoredDirectoryTree(t, f, r)
		})
	}
}

func TestAPKHostRestorationRefusesChangesAfterParentPublication(t *testing.T) {
	for _, kind := range []string{"new-file", "replacement-parent", "mode", "attributes"} {
		t.Run(kind, func(t *testing.T) {
			f := apkHostRestoreDirectoryFixture(t)
			var r *apkRemovalHostRestorer
			changed := false
			guard := func(context.Context) error {
				if r == nil || changed {
					return nil
				}
				if _, ok := r.applied["etc/syswarden"]; !ok {
					return nil
				}
				changed = true
				target := filepath.Join(f.host, "etc/syswarden")
				switch kind {
				case "new-file":
					return os.WriteFile(filepath.Join(target, "administrator-new.toml"), []byte("# new independent state\n"), 0600)
				case "replacement-parent":
					if err := os.Rename(target, filepath.Join(f.host, "private-restored-parent")); err != nil {
						return err
					}
					return os.Mkdir(target, 0700)
				case "mode":
					return chmodSystemTestPathAt(f.host, "etc/syswarden", 0750)
				case "attributes":
					return unix.Setxattr(target, "user.administrator", []byte("preserve"), 0)
				}
				return nil
			}
			r = f.open(t, guard)
			if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err == nil || !changed {
				t.Fatal("changed recovered parent accepted", err, changed)
			}
			if len(r.applied) != 1 {
				t.Fatal("continued after parent custody changed", len(r.applied))
			}
			if _, err := os.Lstat(filepath.Join(f.host, "etc/syswarden/nested")); !os.IsNotExist(err) {
				t.Fatal("descendant published after failed parent custody", err)
			}
		})
	}
}

func TestAPKHostRestorationRefusesMissingDirectoryOutsideBoundedScope(t *testing.T) {
	for _, kind := range []string{"runlevels", "symlink-descendant", "attribute-directory", "too-many-entries"} {
		t.Run(kind, func(t *testing.T) {
			f := apkHostRestoreTestFixture(t, func(host string) {
				switch kind {
				case "symlink-descendant":
					if err := os.Symlink("../init.d/syswarden-core", filepath.Join(host, "etc/syswarden/custom-link")); err != nil {
						t.Fatal(err)
					}
				case "attribute-directory":
					if err := unix.Setxattr(filepath.Join(host, "etc/syswarden"), "user.administrator", []byte("preserve"), 0); err != nil {
						t.Fatal(err)
					}
				case "too-many-entries":
					for i := 0; i < 65; i++ {
						name := fmt.Sprintf("directory-%02d", i)
						if err := os.Mkdir(filepath.Join(host, "etc/syswarden", name), 0700); err != nil {
							t.Fatal(err)
						}
					}
				}
			})
			target := "etc/syswarden"
			if kind == "runlevels" {
				target = "etc/runlevels"
			}
			if err := os.RemoveAll(filepath.Join(f.host, target)); err != nil {
				t.Fatal(err)
			}
			r, err := openAPKRemovalHostRestorer(t.Context(), f.journal, f.host, f.lease, f.original.keys, func(context.Context) error { return nil })
			if r != nil {
				_ = r.Close()
			}
			if err == nil {
				t.Fatal("unsupported directory recovery accepted")
			}
			if _, err := os.Lstat(filepath.Join(f.host, target)); !os.IsNotExist(err) {
				t.Fatal("refused review wrote a directory", err)
			}
		})
	}
}

func TestAPKHostRestorationDirectoryJournalRefusesChangedCustody(t *testing.T) {
	for _, kind := range []string{"stage-child", "directory-replaced", "missing-parent-receipt", "changed-plan"} {
		t.Run(kind, func(t *testing.T) {
			f := apkHostRestoreDirectoryFixture(t)
			r := f.open(t, nil)
			review := r.Review()
			r.publish = func(a int, b string, c int, d string, flags uint) error {
				if kind == "stage-child" {
					return errors.New("injected interruption before directory publication")
				}
				if err := unix.Renameat2(a, b, c, d, flags); err != nil {
					return err
				}
				return errors.New("injected interruption after directory publication")
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(review)); err == nil {
				t.Fatal("interruption was not observed")
			}
			attempt := r.attempt.root.Name()
			stage := r.stageName("etc/syswarden")
			receipt := r.recordName("prepared", "etc/syswarden")
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "stage-child":
				if err := os.WriteFile(filepath.Join(attempt, stage, "unaccounted"), []byte("not retained evidence\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "directory-replaced":
				name := filepath.Join(f.host, "etc/syswarden")
				if err := os.Rename(name, filepath.Join(f.host, "private-first-directory")); err != nil {
					t.Fatal(err)
				}
				if err := mkdirSystemTestAt(f.host, "etc/syswarden", 0755); err != nil {
					t.Fatal(err)
				}
			case "missing-parent-receipt":
				if err := os.Remove(filepath.Join(attempt, receipt)); err != nil {
					t.Fatal(err)
				}
			case "changed-plan":
				if err := os.WriteFile(filepath.Join(attempt, "plan.json"), append(review, ' '), 0600); err != nil {
					t.Fatal(err)
				}
			}
			other, err := openAPKRemovalHostRestorer(t.Context(), f.journal, f.host, f.lease, f.original.keys, func(context.Context) error { return nil })
			if other != nil {
				_ = other.Close()
			}
			if err == nil {
				t.Fatal("changed directory custody accepted")
			}
		})
	}
}
