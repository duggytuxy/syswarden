//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func apkHostRestoreLinkFixture(t *testing.T, target string, loseTree bool) *apkHostRestoreFixture {
	t.Helper()
	f := apkHostRestoreTestFixture(t, func(host string) {
		if err := os.Symlink(target, filepath.Join(host, "etc/syswarden/policy-link")); err != nil {
			t.Fatal(err)
		}
	})
	var err error
	if loseTree {
		err = os.RemoveAll(filepath.Join(f.host, "etc/syswarden"))
	} else {
		err = os.Remove(filepath.Join(f.host, "etc/syswarden/policy-link"))
	}
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAPKHostRestorationRecoversClosedConfigurationLinks(t *testing.T) {
	for _, target := range []string{"99-user.toml", "./99-user.toml", "../syswarden/99-user.toml", "/etc/syswarden/99-user.toml", "keep.toml"} {
		t.Run(target, func(t *testing.T) {
			f := apkHostRestoreLinkFixture(t, target, false)
			r := f.open(t, nil)
			if r.plan.Schema != "syswarden-apk-missing-host-restoration/v3" || len(r.plan.Links) != 1 {
				t.Fatal("link scope not separately reviewed")
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err != nil {
				t.Fatal(err)
			}
			got, err := os.Readlink(filepath.Join(f.host, "etc/syswarden/policy-link"))
			if err != nil || got != target {
				t.Fatal("original link bytes changed", err)
			}
			apkAssertRestoredDirectoryTree(t, f, r)
		})
	}
}

func TestAPKHostRestorationRecoversDirectoryFileAndLinkInOrder(t *testing.T) {
	f := apkHostRestoreLinkFixture(t, "99-user.toml", true)
	r := f.open(t, nil)
	var kinds []string
	r.publish = func(a int, b string, c int, d string, flags uint) error {
		for _, name := range r.operations() {
			if b == r.stageName(name) {
				kinds = append(kinds, r.entries[name].Kind)
			}
		}
		return unix.Renameat2(a, b, c, d, flags)
	}
	if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err != nil {
		t.Fatal(err)
	}
	if kinds[0] != "directory" || kinds[len(kinds)-1] != "symlink" {
		t.Fatal("link published before its retained target", kinds)
	}
	apkAssertRestoredDirectoryTree(t, f, r)
}

func TestAPKHostRestorationRefusesLinksBeyondRetainedData(t *testing.T) {
	for _, kind := range []string{"outside", "cross-tree", "dangling", "chain", "self", "directory", "runlevel", "service-alias"} {
		t.Run(kind, func(t *testing.T) {
			name := "etc/syswarden/policy-link"
			target := map[string]string{"outside": "/etc/passwd", "cross-tree": "../init.d/syswarden-core", "dangling": "missing.toml", "chain": "another-link", "self": "policy-link", "directory": ".", "runlevel": "../../init.d/syswarden-core", "service-alias": "syswarden-core"}[kind]
			if kind == "runlevel" {
				name = "etc/runlevels/default/extra-link"
			}
			if kind == "service-alias" {
				name = "etc/init.d/service-link"
			}
			f := apkHostRestoreTestFixture(t, func(host string) {
				if kind == "chain" {
					if err := os.Symlink("keep.toml", filepath.Join(host, "etc/syswarden/another-link")); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(target, filepath.Join(host, name)); err != nil {
					t.Fatal(err)
				}
			})
			if err := os.Remove(filepath.Join(f.host, name)); err != nil {
				t.Fatal(err)
			}
			r, err := openAPKRemovalHostRestorer(t.Context(), f.journal, f.host, f.lease, f.original.keys, func(context.Context) error { return nil })
			if r != nil {
				_ = r.Close()
			}
			if err == nil {
				t.Fatal("link outside the recovery contract accepted")
			}
			if _, err := os.Lstat(filepath.Join(f.host, name)); !os.IsNotExist(err) {
				t.Fatal("refused link review mutated host", err)
			}
		})
	}
}

func TestAPKHostRestorationPreservesConcurrentConfigurationLinkTarget(t *testing.T) {
	for _, kind := range []string{"link", "file", "directory", "changed-retained-target"} {
		t.Run(kind, func(t *testing.T) {
			f := apkHostRestoreLinkFixture(t, "99-user.toml", false)
			r := f.open(t, nil)
			target := filepath.Join(f.host, "etc/syswarden/policy-link")
			r.publish = func(a int, b string, c int, d string, flags uint) error {
				if d == "policy-link" {
					switch kind {
					case "link":
						if err := os.Symlink("administrator-choice", target); err != nil {
							t.Fatal(err)
						}
					case "file":
						if err := os.WriteFile(target, []byte("independent replacement\n"), 0600); err != nil {
							t.Fatal(err)
						}
					case "directory":
						if err := os.Mkdir(target, 0700); err != nil {
							t.Fatal(err)
						}
					case "changed-retained-target":
						if err := os.WriteFile(filepath.Join(f.host, "etc/syswarden/99-user.toml"), []byte("administrator modified policy\n"), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				return unix.Renameat2(a, b, c, d, flags)
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err == nil {
				t.Fatal("changed target accepted")
			}
			if _, ok := r.applied["etc/syswarden/policy-link"]; ok {
				t.Fatal("changed link recorded as applied")
			}
			switch kind {
			case "link":
				value, err := os.Readlink(target)
				if err != nil || value != "administrator-choice" {
					t.Fatal("administrator link changed", err)
				}
			case "file":
				value, err := readSystemTestFileAt(f.host, "etc/syswarden/policy-link")
				if err != nil || string(value) != "independent replacement\n" {
					t.Fatal("administrator file changed", err)
				}
			case "directory":
				info, err := os.Lstat(target)
				if err != nil || !info.IsDir() {
					t.Fatal("administrator directory changed", err)
				}
			case "changed-retained-target":
				value, err := os.ReadFile(filepath.Join(f.host, "etc/syswarden/99-user.toml"))
				if err != nil || string(value) != "administrator modified policy\n" {
					t.Fatal("administrator target overwritten", err)
				}
			}
		})
	}
}

func TestAPKHostRestorationResumesExactConfigurationLinkAfterInterruption(t *testing.T) {
	for _, point := range []string{"before-publication", "after-publication"} {
		t.Run(point, func(t *testing.T) {
			f := apkHostRestoreLinkFixture(t, "99-user.toml", true)
			r := f.open(t, nil)
			review := r.Review()
			r.publish = func(a int, b string, c int, d string, flags uint) error {
				if d == "policy-link" && point == "before-publication" {
					return errors.New("injected link publication interruption")
				}
				if err := unix.Renameat2(a, b, c, d, flags); err != nil {
					return err
				}
				if d == "policy-link" {
					return errors.New("injected link receipt interruption")
				}
				return nil
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(review)); err == nil {
				t.Fatal("injected interruption was not observed")
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r = f.open(t, nil)
			if !bytes.Equal(review, r.Review()) {
				t.Fatal("link recovery review changed")
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(review)); err != nil {
				t.Fatal(err)
			}
			apkAssertRestoredDirectoryTree(t, f, r)
		})
	}
}
