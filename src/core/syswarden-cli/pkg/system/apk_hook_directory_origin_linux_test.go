//go:build linux

package system

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syswarden-cli/config"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKSharedHookDirectoryGenerationAcrossTerminalReopen(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "hooks")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	held, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.close()
	original, err := observeAPKSharedHookDirectory(held)
	if errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("test filesystem does not report directory generation: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.close()
	if err := verifyAPKSharedHookDirectoryOrigin(opened, original); err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"handle", "birth", "inode"} {
		t.Run(change, func(t *testing.T) {
			different := *original
			switch change {
			case "handle":
				different.HandleSHA256 = strings.Repeat("f", 64)
			case "birth":
				different.BirthNanoseconds ^= 1
			case "inode":
				different.Inode++
			}
			if err := verifyAPKSharedHookDirectoryOrigin(opened, &different); err == nil {
				t.Fatal("a different directory generation was accepted")
			}
		})
	}
	if err := os.Rename(path, filepath.Join(root, "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	replacement, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.close()
	if err := verifyAPKSharedHookDirectoryOrigin(held, original); err == nil {
		t.Fatal("the moved original was accepted under a new name")
	}
	if err := verifyAPKSharedHookDirectoryOrigin(replacement, original); err == nil {
		t.Fatal("the replacement directory was accepted")
	}
	if err := verifyAPKSharedHookDirectoryOrigin(nil, nil); err != nil {
		t.Fatal("a historical record without a generation acquired a new requirement", err)
	}
}

func TestAPKHookDirectoryMarkerRecoveryPreservesOriginalObject(t *testing.T) {
	for _, cut := range []string{"ordinary", "quarantined", "non-executable", "empty", "preserved", "different-marker", "extra-link"} {
		t.Run(cut, func(t *testing.T) {
			base := t.TempDir()
			path := filepath.Join(base, "hooks")
			if err := os.Mkdir(path, 0755); err != nil {
				t.Fatal(err)
			} // #nosec G301 -- This owner-only fixture models the public APK hook directory header.
			if err := os.Chmod(path, 0755); err != nil {
				t.Fatal(err)
			} // #nosec G302 -- The real public APK directory mode is part of the assertion.
			d, err := openExistingPinnedServiceDirectory(path)
			if err != nil {
				t.Fatal(err)
			}
			defer d.close()
			body, err := apkTransitionGateBytes(strings.Repeat("b", 64))
			if err != nil {
				t.Fatal(err)
			}
			file, err := d.root.OpenFile(apkTransitionGateName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0755)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if _, err := file.Write(body); err != nil {
				t.Fatal(err)
			}
			if err := file.Chmod(0755); err != nil {
				t.Fatal(err)
			} // #nosec G302 -- The starting object is the executable gate exercised by this private fixture.
			from, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			id, err := apkLauncherIdentity(from)
			if err != nil {
				t.Fatal(err)
			}
			origin, err := observeAPKSharedHookDirectory(d)
			if errors.Is(err, unix.EOPNOTSUPP) {
				t.Skipf("test filesystem has no object handles: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			gen, err := config.ObserveAPKHookFileGeneration(file)
			if err != nil {
				t.Fatal(err)
			}
			binding := &config.APKHookMarkerBinding{Record: config.APKHookDirectoryMarker{Schema: config.APKHookDirectoryMarkerSchema, ExecutionSHA256: strings.Repeat("b", 64), Generation: gen}, Parent: *origin, OriginalDevice: id.Device, OriginalInode: id.Inode, UID: id.UID, GID: id.GID, Original: body, Quarantine: ".syswarden-apk-retired-" + strings.Repeat("c", 32)}
			guard := func() error { return verifyAPKSharedHookDirectoryOrigin(d, origin) }
			if cut == "different-marker" || cut == "extra-link" {
				if cut == "different-marker" {
					if err := d.root.WriteFile(binding.Name(), []byte("independent"), 0600); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Link(filepath.Join(path, apkTransitionGateName), filepath.Join(path, "independent")); err != nil {
					t.Fatal(err)
				}
				if err := finishAPKHookDirectoryMarker(t.Context(), d, binding, guard, nil); err == nil {
					t.Fatal("accepted competing or linked object")
				}
				unchanged, err := d.root.ReadFile(apkTransitionGateName)
				if err != nil || !bytes.Equal(unchanged, body) {
					t.Fatal("original gate changed", err)
				}
				return
			}
			stop := errors.New("stop at reviewed marker boundary")
			err = finishAPKHookDirectoryMarker(t.Context(), d, binding, guard, func(phase string) error {
				if phase == cut {
					return stop
				}
				return nil
			})
			if cut != "ordinary" && !errors.Is(err, stop) {
				t.Fatalf("boundary %s: %v", cut, err)
			}
			if cut == "ordinary" && err != nil {
				t.Fatal(err)
			}
			if err := finishAPKHookDirectoryMarker(t.Context(), d, binding, guard, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := d.root.Lstat(apkTransitionGateName); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("public gate survived", err)
			}
			if _, err := d.root.Lstat(binding.Quarantine); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("temporary quarantine survived", err)
			}
			final, err := d.root.Lstat(binding.Name())
			if err != nil || !os.SameFile(from, final) || final.Mode() != 0600 || final.Size() != 0 {
				t.Fatalf("durable inert marker differs from original gate: %v %v", final, err)
			}
			if err := guard(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
