//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPackageRuntimeRetirementRejectsUnretiredFilesWithoutMutation(t *testing.T) {
	for _, logical := range hostRemovalMountRoots {
		t.Run(logical, func(t *testing.T) {
			base := t.TempDir()
			path := filepath.Join(base, "product")
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, ".administrator.conf"), []byte("keep effective configuration\n"), 0600); err != nil {
				t.Fatal(err)
			}
			err := attestRuntimeRetirementRoot(path, logical, systemTestUID(t), systemTestGID(t), nil)
			if err == nil || !strings.Contains(err.Error(), "unretired artifact") {
				t.Fatal("native erase admitted an unresolved file", err)
			}
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			content, err := root.ReadFile(".administrator.conf")
			if err != nil || string(content) != "keep effective configuration\n" {
				t.Fatal("read-only retirement check changed the administrator file", err)
			}
		})
	}
}

func TestPackageRuntimeRetirementAcceptsOnlyEmptyRuntimeSkeleton(t *testing.T) {
	for _, logical := range []string{"/etc/syswarden", "/var/log/syswarden", "/var/lib/syswarden"} {
		t.Run(logical, func(t *testing.T) {
			base := t.TempDir()
			path := filepath.Join(base, "product")
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			directories, _ := packageRetirementChildren(logical)
			for _, name := range directories {
				if err := os.Mkdir(filepath.Join(path, name), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := attestRuntimeRetirementRoot(path, logical, systemTestUID(t), systemTestGID(t), nil); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(path, "administrator"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := attestRuntimeRetirementRoot(path, logical, systemTestUID(t), systemTestGID(t), nil); err == nil {
				t.Fatal("an empty administrator directory was adopted")
			}
		})
	}
}

func TestPackageRuntimeRetirementRefusesNestedAndConcurrentRemainders(t *testing.T) {
	for _, phase := range []string{"before", "after", "replacement"} {
		t.Run(phase, func(t *testing.T) {
			base := t.TempDir()
			path := filepath.Join(base, "product")
			modules := filepath.Join(path, "config", "modules")
			if err := os.MkdirAll(modules, 0700); err != nil {
				t.Fatal(err)
			}
			change := func() {
				if phase == "replacement" {
					if err := os.Rename(modules, filepath.Join(base, "retained-modules")); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(modules, 0700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(filepath.Join(modules, "operator.toml"), []byte("private configuration\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var hook func()
			if phase == "before" {
				change()
			} else {
				hook = change
			}
			if err := attestRuntimeRetirementRoot(path, "/etc/syswarden", systemTestUID(t), systemTestGID(t), hook); err == nil {
				t.Fatal("nested or concurrent remainder allowed native erase")
			}
		})
	}
}

func TestPackageRuntimeRetirementDoesNotFollowSkeletonLinks(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "product")
	outside := filepath.Join(base, "administrator")
	for _, directory := range []string{path, outside} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(path, "config")); err != nil {
		t.Fatal(err)
	}
	if err := attestRuntimeRetirementRoot(path, "/etc/syswarden", systemTestUID(t), systemTestGID(t), nil); err == nil {
		t.Fatal("symlinked skeleton accepted")
	}
	if _, err := os.Lstat(outside); err != nil {
		t.Fatal("external directory was changed", err)
	}
}

// Exercise the actual generated descriptor with bound executable bytes, not a
// filename-only allowlist. Read-only admission must not delete any payload.
func TestNativeRemovalAdmitsOnlyBoundActivationDescriptor(t *testing.T) {
	for _, mutation := range []string{"current", "legacy", "absent", "unbound", "substituted-descriptor", "modified-core", "symlink", "hardlink", "unsafe-mode", "late-change", "late-replacement"} {
		t.Run(mutation, func(t *testing.T) {
			base, root, expected := standalonePayloadFixture(t)
			name := "syswarden/" + filepath.Base(nativeActivationDescriptorPath)
			descriptor := nativeActivationDescriptorFor(expected["bin/syswarden-cli"], expected["bin/syswarden-core"])
			if mutation == "legacy" {
				descriptor = nativeActivationLegacyDescriptorFor(expected["bin/syswarden-cli"], expected["bin/syswarden-core"])
			}
			raw, err := canonicalNativeActivationDescriptor(descriptor)
			if err != nil {
				t.Fatal(err)
			}
			if mutation != "absent" {
				if err := root.WriteFile(name, raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err := root.Chmod(name, 0644); err != nil { // #nosec G302 -- establish exact private fixture metadata independently of umask
					t.Fatal(err)
				}
			}
			var after func()
			digests := func() (map[string]string, error) { return expected, nil }
			switch mutation {
			case "unbound":
				digests = nil
			case "substituted-descriptor":
				if err := root.WriteFile(name, []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "modified-core":
				if err := root.WriteFile("syswarden/bin/syswarden-core", []byte("changed runtime\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := root.Rename(name, "administrator.json"); err != nil {
					t.Fatal(err)
				}
				if err := root.Symlink("../administrator.json", name); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := root.Link(name, "administrator.json"); err != nil {
					t.Fatal(err)
				}
			case "unsafe-mode":
				if err := root.Chmod(name, 0666); err != nil { // #nosec G302 -- [0666] Make the activation descriptor world-writable to test unsafe mode rejection.
					t.Fatal(err)
				}
			case "late-change", "late-replacement":
				after = func() {
					changed := append([]byte(nil), raw...)
					if mutation == "late-replacement" {
						if err := root.Rename(name, "retained-descriptor.json"); err != nil {
							t.Fatal(err)
						}
					} else {
						// Exercise a same-length content change on the original inode.
						changed[len(changed)-1] = ' '
					}
					if err := root.WriteFile(name, changed, 0600); err != nil {
						t.Fatal(err)
					}
					if err := root.Chmod(name, 0644); err != nil { // #nosec G302 -- establish exact private fixture metadata independently of umask
						t.Fatal(err)
					}
				}
			}
			err = attestRuntimeRetirementRootWithPayload(filepath.Join(base, "syswarden"), "/opt/syswarden", systemTestUID(t), systemTestGID(t), after, nil, digests)
			allowed := mutation == "current" || mutation == "legacy" || mutation == "absent"
			if allowed && err != nil {
				t.Fatal(err)
			}
			if !allowed && err == nil {
				t.Fatal("native retirement accepted unbound or changed payload")
			}
			if mutation != "absent" {
				if _, err := root.Lstat(name); err != nil {
					t.Fatal("read-only inventory removed descriptor", err)
				}
			}
			if _, err := root.Lstat("syswarden/bin/syswarden-cli"); err != nil {
				t.Fatal("read-only inventory removed executable", err)
			}
		})
	}
}

func TestHistoricalDEBPayloadRetainsOnlyReviewedFlatBackup(t *testing.T) {
	base, root, expected := standalonePayloadFixture(t)
	descriptor := nativeActivationDescriptorFor(expected["bin/syswarden-cli"], expected["bin/syswarden-core"])
	raw, err := canonicalNativeActivationDescriptor(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	descriptorName := "syswarden/" + filepath.Base(nativeActivationDescriptorPath)
	if err := root.WriteFile(descriptorName, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := root.Chmod(descriptorName, 0644); err != nil { // #nosec G302 -- match the signed package descriptor mode in the fixture
		t.Fatal(err)
	}
	name := "syswarden/" + filepath.Base(debHistoricalBackup)
	body := []byte("original operator input\n")
	if err := root.WriteFile(name, body, 0600); err != nil {
		t.Fatal(err)
	}
	file, err := root.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	proof, err := inspectDEBFinishFile(file, 0600, 1<<20)
	if errors.Is(err, unix.EOPNOTSUPP) {
		t.Skip("filesystem must support persistent file handles")
	}
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := apkRemovalDescriptorAttributes(file)
	if err != nil {
		t.Fatal(err)
	}
	var plan debHistoryPlan
	plan.Files[7] = debHistoryOriginal{proof, attrs}
	check := func(history *debHistoryPlan, between func()) error {
		return attestRuntimeRetirementRootWithPayload(filepath.Join(base, "syswarden"), "/opt/syswarden", systemTestUID(t), systemTestGID(t), between, nil, func() (map[string]string, error) { return expected, nil }, history)
	}
	if err := check(&plan, nil); err != nil {
		t.Fatalf("verified original excluded from payload: %v", err)
	}
	if err := check(nil, nil); err == nil {
		t.Fatal("admitted historical flat input without its review")
	}
	if err := root.WriteFile("syswarden/administrator", body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(&plan, nil); err == nil {
		t.Fatal("admitted an additional administrator file")
	}
	if err := root.Remove("syswarden/administrator"); err != nil {
		t.Fatal(err)
	}
	if err := check(&plan, func() {
		if err := root.Rename(name, "saved-original"); err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(name, body, 0600); err != nil {
			t.Fatal(err)
		}
	}); err == nil {
		t.Fatal("admitted a different flat-file generation with identical contents")
	}
}
