//go:build linux

package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdLinkedDefinitionRetainsProtectedNativeContent(t *testing.T) {
	for _, location := range []string{"usr/lib/dracut/modules.d/98dracut-systemd/linked.service", "usr/local/lib/admin/definition", "etc/admin/definition", "opt/admin/definition"} {
		t.Run(strings.ReplaceAll(location, "/", "_"), func(t *testing.T) {
			host, paths, write := systemdPolicyDependencyFixture(t)
			write(location, "[Unit]\nAfter=network.target\n[Service]\nExecStart=/bin/true\n")
			link := "usr/lib/systemd/system/linked.service"
			target := "/" + location
			if strings.HasPrefix(location, "usr/lib/dracut/") {
				target = "../../dracut/modules.d/98dracut-systemd/linked.service"
			}
			if err := os.Symlink(target, filepath.Join(host.files.root, link)); err != nil {
				t.Fatal(err)
			}
			before, err := captureSystemdPolicyDependencies(host, paths)
			if err != nil {
				t.Fatal("protected linked unit refused", err)
			}
			if proof := before["systemd-dependency:"+link]; proof.identity == nil || proof.content != target {
				t.Fatal("linked unit custody lost")
			}
			if proof := before["systemd-dependency:"+location]; proof.identity == nil || !strings.Contains(proof.content, "ExecStart=/bin/true") {
				t.Fatal("actual linked definition not retained")
			}
			again, err := captureSystemdPolicyDependencies(host, paths)
			if err != nil || !sameNativeOpenRCProofs(before, again) {
				t.Fatal("stable linked unit changed", err)
			}
			write(location, "[Unit]\nDescription=changed independent unit\n")
			changed, err := captureSystemdPolicyDependencies(host, paths)
			if err != nil || sameNativeOpenRCProofs(before, changed) {
				t.Fatal("linked content drift lost", err)
			}
			write(location, "[Unit]\nRequires="+systemdPolicyUnit+"\n")
			if _, err := captureSystemdPolicyDependencies(host, paths); err == nil {
				t.Fatal("linked activation dependency admitted")
			}
		})
	}
}

func TestSystemdLinkedDefinitionRejectsUnsafeExternalInputs(t *testing.T) {
	for _, variant := range []string{"runtime", "pseudo", "missing", "writable-leaf", "writable-parent", "leaf-alias", "parent-alias", "hardlink", "directory", "oversized", "include", "dependency-link", "owned-target-name", "noncanonical-target"} {
		t.Run(variant, func(t *testing.T) {
			host, paths, write := systemdPolicyDependencyFixture(t)
			location := "opt/admin/definition"
			if variant == "runtime" {
				location = "run/admin/definition"
			}
			if variant == "owned-target-name" {
				location = "opt/admin/wg-quick@.service"
			}
			if variant == "pseudo" {
				location = "proc/1/status"
			}
			if variant != "missing" {
				write(location, "[Unit]\nDescription=independent definition\n")
			}
			target := filepath.Join(host.files.root, location)
			switch variant {
			case "writable-leaf":
				if err := os.Chmod(target, 0666); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "writable-parent":
				if err := os.Chmod(filepath.Dir(target), 0777); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "leaf-alias":
				if err := os.Rename(target, target+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("definition.original", target); err != nil {
					t.Fatal(err)
				}
			case "parent-alias":
				if err := os.Rename(filepath.Dir(target), filepath.Dir(target)+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("admin.original", filepath.Dir(target)); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(target, target+".extra"); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
				// Nonregular external definitions are never opened as ordinary files.
				if err := os.Mkdir(target, 0700); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				write(location, strings.Repeat("# bounded\n", systemdPolicyDependencyFileLimit))
			case "include":
				write(location, ".include /opt/admin/other\n")
			}
			link := "etc/systemd/system/linked.service"
			if variant == "dependency-link" {
				link = "etc/systemd/system/multi-user.target.wants/linked.service"
				if err := os.MkdirAll(filepath.Join(host.files.root, filepath.Dir(link)), 0700); err != nil {
					t.Fatal(err)
				}
			}
			targetLink := "/" + location
			if variant == "noncanonical-target" {
				targetLink = "/opt/admin/../admin/definition"
			}
			if err := os.Symlink(targetLink, filepath.Join(host.files.root, link)); err != nil {
				t.Fatal(err)
			}
			if _, err := captureSystemdPolicyDependencies(host, paths); err == nil {
				t.Fatal("unsafe external definition admitted")
			}
		})
	}
}
