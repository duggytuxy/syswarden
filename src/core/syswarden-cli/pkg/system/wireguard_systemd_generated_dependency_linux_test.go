//go:build linux

package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func systemdGeneratedDependencyFixture(t *testing.T, suffix, base, target string) (systemdPolicyHost, []string, func(string, string), string) {
	t.Helper()
	host, paths, write := systemdPolicyDependencyFixture(t)
	generator := "run/systemd/generator.early"
	dependency := generator + "/default.target." + suffix + "/" + base
	if err := os.MkdirAll(filepath.Join(host.files.root, filepath.Dir(dependency)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(host.files.root, dependency)); err != nil {
		t.Fatal(err)
	}
	paths = append([]string{"/" + generator}, paths...)
	return host, paths, write, dependency
}

func TestSystemdGeneratedDependencyUsesProtectedPlainNameLookup(t *testing.T) {
	for _, suffix := range []string{"wants", "requires", "upholds"} {
		t.Run(suffix, func(t *testing.T) {
			host, paths, write, dependency := systemdGeneratedDependencyFixture(t, suffix, "administrator.service", "../administrator.service")
			before, err := captureSystemdPolicyDependencies(host, paths)
			if err != nil {
				t.Fatal("valid generated dependency refused", err)
			}
			link := before["systemd-dependency:"+dependency]
			if link.identity == nil || link.content != "../administrator.service" {
				t.Fatal("original dependency link not retained")
			}
			absent, ok := before["systemd-dependency:run/systemd/generator.early/administrator.service"]
			if !ok || absent.identity != nil {
				t.Fatal("literal target absence not retained")
			}
			file := before["systemd-dependency:etc/systemd/system/administrator.service"]
			if file.identity == nil || !strings.Contains(file.content, "ExecStart=/bin/true") {
				t.Fatal("actual definition not retained")
			}
			again, err := captureSystemdPolicyDependencies(host, paths)
			if err != nil || !sameNativeOpenRCProofs(before, again) {
				t.Fatal("stable generated dependency changed", err)
			}
			write("run/systemd/generator.early/administrator.service", "[Unit]\nDescription=late independent definition\n")
			changed, err := captureSystemdPolicyDependencies(host, paths)
			if err != nil || sameNativeOpenRCProofs(before, changed) {
				t.Fatal("late literal target lost from custody", err)
			}
			write("run/systemd/generator.early/administrator.service", "[Unit]\nWants="+systemdPolicyUnit+"\n")
			if _, err := captureSystemdPolicyDependencies(host, paths); err == nil {
				t.Fatal("late owned activator admitted")
			}
		})
	}
}

func TestSystemdGeneratedDependencyRefusesAmbiguousOrUnsafeLookup(t *testing.T) {
	for _, variant := range []string{"missing", "different-name", "template", "outside", "unsafe-alternative", "shadowed-activator", "alias-activator", "cycle", "direct-owned"} {
		t.Run(variant, func(t *testing.T) {
			base, target := "administrator.service", "../administrator.service"
			switch variant {
			case "missing":
				base, target = "missing.service", "../missing.service"
			case "different-name":
				target = "../other.service"
			case "template":
				base, target = "administrator@case.service", "../administrator@case.service"
			case "outside":
				target = "/etc/administrator.service"
			case "direct-owned":
				base, target = systemdPolicyUnit, "../"+systemdPolicyUnit
			}
			host, paths, write, _ := systemdGeneratedDependencyFixture(t, "wants", base, target)
			switch variant {
			case "unsafe-alternative":
				write("usr/lib/systemd/system/administrator.service", "[Unit]\nDescription=unsafe alternate\n")
				if err := os.Chmod(filepath.Join(host.files.root, "usr/lib/systemd/system/administrator.service"), 0666); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "shadowed-activator":
				write("usr/lib/systemd/system/administrator.service", "[Unit]\nWants="+systemdPolicyUnit+"\n")
			case "alias-activator":
				if err := os.Symlink("wg-quick@.service", filepath.Join(host.files.root, "usr/lib/systemd/system/administrator.service")); err != nil {
					t.Fatal(err)
				}
			case "cycle":
				if err := os.Symlink("/run/systemd/generator.early/default.target.wants/administrator.service", filepath.Join(host.files.root, "usr/lib/systemd/system/administrator.service")); err != nil {
					t.Fatal(err)
				}
			}
			admin := filepath.Join(host.files.root, "etc/systemd/system/administrator.service")
			original, err := os.ReadFile(admin) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			identity, err := os.Stat(admin)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := captureSystemdPolicyDependencies(host, paths); err == nil {
				t.Fatal("ambiguous generated dependency admitted")
			}
			after, err := os.ReadFile(admin) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil || string(original) != string(after) {
				t.Fatal("administrator content changed", err)
			}
			afterIdentity, err := os.Stat(admin)
			if err != nil || !sameWireGuardDefinitionIdentity(identity, afterIdentity) {
				t.Fatal("administrator identity changed", err)
			}
		})
	}
}
