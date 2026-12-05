//go:build linux

package system

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdPolicyDependenciesRejectPossibleActivators(t *testing.T) {
	for _, key := range []string{"Wants", "Requires", "Requisite", "BindsTo", "BindTo", "RequiresOverridable", "RequisiteOverridable", "Upholds", "OnSuccess", "OnFailure", "Unit", "Service", "Sockets"} {
		t.Run(key, func(t *testing.T) {
			if err := inspectSystemdPolicyDependencyContent("administrator.service", []byte("[Unit]\n"+key+"="+systemdPolicyUnit+"\n")); err == nil {
				t.Fatal("direct activator admitted")
			}
		})
	}
	for _, raw := range []string{
		"Wants=wg-quick@%i.service\n", "Requires=%i.service\n", "OnFailure=%n\n", "Upholds=%p@wg-syswarden.service\n", "Unit=wg-quick@wg-syswarden.timer\n",
		"Wants=other.service \\\n# ignored during continuation\n; also ignored\n wg-quick@wg-syswarden.service\n", "Requires='wg-quick@wg-syswarden.service'\n", "Requires=wg\\x2dquick@wg-syswarden.service\n",
		"Wants=wg-quick@wg-syswarden.service\nWants=\n", ".include /etc/administrator.conf\n", "Requires=other.service \\\n", "\ufeffWants=wg-quick@wg-syswarden.service\n",
	} {
		t.Run(fmt.Sprintf("input-%x", []byte(raw[:min(len(raw), 12)])), func(t *testing.T) {
			if err := inspectSystemdPolicyDependencyContent("administrator.service", []byte(raw)); err == nil {
				t.Fatal("unresolved activator admitted", raw)
			}
		})
	}
	for _, raw := range []string{
		"[Unit]\nDescription=wg-quick@wg-syswarden.service\nAfter=wg-quick@wg-syswarden.service\n", "# Wants=wg-quick@wg-syswarden.service\nWants=administrator.service\n",
		"[Unit]\nRequires=systemd-fsck@%i.service\nBindsTo=%i.device\n", "Wants=wg-quick@independent.service\n", "Wants=\n", "[Install]\nWantedBy=multi-user.target\n",
	} {
		if err := inspectSystemdPolicyDependencyContent("administrator.service", []byte(raw)); err != nil {
			t.Fatal("unrelated fixed dependency refused", err, raw)
		}
	}
}

func systemdPolicyDependencyFixture(t *testing.T) (systemdPolicyHost, []string, func(string, string)) {
	t.Helper()
	root := t.TempDir()
	paths := []string{"/etc/systemd/system", "/usr/lib/systemd/system"}
	for _, name := range paths {
		if err := os.MkdirAll(filepath.Join(root, strings.TrimPrefix(name, "/")), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, content string) {
		t.Helper()
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("usr/lib/systemd/system/wg-quick@.service", "[Unit]\nAfter=network-online.target\n[Service]\nExecStart=/usr/bin/wg-quick up %i\n")
	write("etc/systemd/system/administrator.service", "[Unit]\nWants=network-online.target\n[Service]\nExecStart=/bin/true\n")
	return systemdPolicyHost{files: nativeOpenRCObserver{root: root, uid: uint32(os.Getuid()), gid: uint32(os.Getgid())}}, paths, write // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
}

func TestSystemdPolicyDependenciesInventoryRefusesUnloadedAndIndirectRoutes(t *testing.T) {
	for _, variant := range []string{"inline-unloaded", "dropin", "type-dropin", "implicit-timer", "implicit-socket-template", "template-alias", "enabled-alias", "outside-alias", "alias-cycle", "writable-file", "hardlink", "include"} {
		t.Run(variant, func(t *testing.T) {
			host, paths, write := systemdPolicyDependencyFixture(t)
			root := host.files.root
			admin := filepath.Join(root, "etc/systemd/system/administrator.service")
			link := func(target, name string) {
				t.Helper()
				file := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, file); err != nil {
					t.Fatal(err)
				}
			}
			switch variant {
			case "inline-unloaded":
				write("etc/systemd/system/administrator.service", "[Unit]\nWants="+systemdPolicyUnit+"\n")
			case "dropin":
				write("etc/systemd/system/administrator.service.d/activation.conf", "[Unit]\nRequires="+systemdPolicyUnit+"\n")
			case "type-dropin":
				write("usr/lib/systemd/system/service.d/activation.conf", "[Unit]\nUpholds=%i.service\n")
			case "implicit-timer":
				write("etc/systemd/system/wg-quick@wg-syswarden.timer", "[Timer]\nOnBootSec=1\n")
			case "implicit-socket-template":
				write("usr/lib/systemd/system/wg-quick@.socket", "[Socket]\nListenStream=1234\n")
			case "template-alias":
				link("wg-quick@.service", "usr/lib/systemd/system/administrator@.service")
			case "enabled-alias":
				link("/usr/lib/systemd/system/wg-quick@.service", "etc/systemd/system/multi-user.target.wants/administrator@wg-syswarden.service")
			case "outside-alias":
				link("/etc/administrator-unit", "etc/systemd/system/alias.service")
			case "alias-cycle":
				link("second.service", "etc/systemd/system/first.service")
				link("first.service", "etc/systemd/system/second.service")
			case "writable-file":
				if err := os.Chmod(admin, 0666); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(admin, filepath.Join(root, "etc/systemd/system/alias.service")); err != nil {
					t.Fatal(err)
				}
			case "include":
				write("etc/systemd/system/administrator.service", ".include /etc/administrator-unit\n")
			}
			before, err := os.ReadFile(admin) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			identity, err := os.Stat(admin)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := captureSystemdPolicyDependencies(host, paths); err == nil {
				t.Fatal("unsafe dependency inventory admitted")
			}
			after, err := os.ReadFile(admin) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("administrator bytes changed", err)
			}
			afterIdentity, err := os.Stat(admin)
			if err != nil || !sameWireGuardDefinitionIdentity(identity, afterIdentity) {
				t.Fatal("administrator identity changed", err)
			}
		})
	}
}

func TestSystemdPolicyDependenciesRetainExactFilesLinksAndMembership(t *testing.T) {
	host, paths, write := systemdPolicyDependencyFixture(t)
	root := host.files.root
	write("usr/lib/systemd/system/independent.service", "[Unit]\nWants=network-online.target\n")
	if err := os.Symlink("usr/lib", filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/lib/systemd/system/independent.service", filepath.Join(root, "etc/systemd/system/independent-alias.service")); err != nil {
		t.Fatal(err)
	}
	before, err := captureSystemdPolicyDependencies(host, paths)
	if err != nil {
		t.Fatal(err)
	}
	if p := before["systemd-dependency:etc/systemd/system/"]; p.identity == nil || !strings.Contains(p.content, "administrator.service") {
		t.Fatal("root membership was lost during descendant reads")
	}
	if p := before["systemd-dependency:lib"]; p.identity == nil || p.content != "usr/lib" {
		t.Fatal("merged vendor alias was not retained")
	}
	again, err := captureSystemdPolicyDependencies(host, paths)
	if err != nil || !sameNativeOpenRCProofs(before, again) {
		t.Fatal("stable inventory changed", err)
	}
	write("etc/systemd/system/administrator.service", "[Unit]\nWants=network-online.target\nDescription=changed\n")
	changed, err := captureSystemdPolicyDependencies(host, paths)
	if err != nil || sameNativeOpenRCProofs(before, changed) {
		t.Fatal("changed administrator content lost from custody", err)
	}
	write("etc/systemd/system/administrator.service.d/new.conf", "[Unit]\nAfter=network.target\n")
	added, err := captureSystemdPolicyDependencies(host, paths)
	if err != nil || sameNativeOpenRCProofs(changed, added) {
		t.Fatal("added drop-in lost from custody", err)
	}
	write("etc/systemd/system/administrator.service.d/new.conf", "[Unit]\nWants="+systemdPolicyUnit+"\n")
	if _, err := captureSystemdPolicyDependencies(host, paths); err == nil {
		t.Fatal("late activator admitted before unmask")
	}
}

func TestSystemdPolicyDependenciesBoundTotalInventory(t *testing.T) {
	host, paths, write := systemdPolicyDependencyFixture(t)
	content := strings.Repeat("# bounded independent comment\n", 4000)
	for n := 0; n < 40; n++ {
		write(fmt.Sprintf("usr/lib/systemd/system/independent-%d.service", n), content)
	}
	if _, err := captureSystemdPolicyDependencies(host, paths); err == nil {
		t.Fatal("excessive unit content inventory admitted")
	}
	if err := inspectSystemdPolicyDependencyContent("large.service", []byte(strings.Repeat("a", systemdPolicyDependencyLineLimit+1))); err == nil {
		t.Fatal("excessive logical line admitted")
	}
}
