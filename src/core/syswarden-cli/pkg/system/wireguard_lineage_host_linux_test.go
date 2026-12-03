//go:build linux

package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syswarden-cli/pkg/wireguardstate"
	"testing"
)

func lineageSystemdFixture(t *testing.T) (systemdPolicyHost, map[string]string, func(string, string)) {
	t.Helper()
	host, paths, write := systemdPolicyDependencyFixture(t)
	host.lineage = true
	write("usr/bin/wg-quick", "private fixture executable\n")
	write("usr/bin/systemctl", "private fixture manager\n")
	properties := systemdPolicyPropertyFixture()
	host.query = func(_ context.Context, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "--no-pager show --property=UnitPath --value" {
			return []byte(strings.Join(paths, " ") + "\n"), nil
		}
		return systemdPolicyPropertyWire(properties), nil
	}
	host.attest = func() error { return nil }
	return host, properties, write
}

func TestLineageSystemdArchiveNamespaceDoesNotRelaxActiveManagerCustody(t *testing.T) {
	for _, variant := range []string{"inert-capsule", "active-mask", "mask-symlink", "pending-manager-reload", "active-process", "inline-dependency", "changed-unit", "unknown-namespace", "restarted-inactive"} {
		t.Run(variant, func(t *testing.T) {
			host, properties, write := lineageSystemdFixture(t)
			before, err := observeLineageSystemdHost(t.Context(), host)
			if err != nil {
				t.Fatal(err)
			}
			guard := &WireGuardLineageGuard{manager: "systemd", systemd: host, inputs: before.inputs, properties: before.properties, lookup: before.lookup}
			switch variant {
			case "inert-capsule":
				write("etc/systemd/system/"+wireguardstate.LineageRetirementArchiveDirectoryName+"/generation-01-fixture/retained", "private inert fixture")
				// The graph engine separately attests inert record bytes. During a move
				// these fixed names can disappear in any approved exact custody phase.
				write("etc/systemd/system/.syswarden-wg-policy-fence-v1.intent", "retained graph member")
			case "active-mask":
				write("etc/systemd/system/"+systemdPolicyUnit, "")
			case "mask-symlink":
				if err := os.Symlink("/dev/null", filepath.Join(host.files.root, "etc/systemd/system", systemdPolicyUnit)); err != nil {
					t.Fatal(err)
				}
			case "pending-manager-reload":
				properties["NeedDaemonReload"] = "yes"
			case "active-process":
				properties["MainPID"] = "42"
			case "inline-dependency":
				write("etc/systemd/system/administrator.service", "[Unit]\nWants="+systemdPolicyUnit+"\n")
			case "changed-unit":
				write("etc/systemd/system/administrator.service", "[Service]\nExecStart=/bin/false\n")
			case "unknown-namespace":
				write("etc/systemd/system/.administrator-archive/retained", "operator bytes")
			case "restarted-inactive":
				properties["InactiveEnterTimestampMonotonic"] = "42"
			}
			if err := guard.Revalidate(t.Context()); (err == nil) != (variant == "inert-capsule") {
				t.Fatal("unexpected lineage custody decision", variant, err)
			}
			if err := guard.Close(); err != nil {
				t.Fatal(err)
			}
			if err := guard.Revalidate(t.Context()); err == nil {
				t.Fatal("closed custody was reused")
			}
		})
	}
}

func TestLineageOpenRCRequiresRemovedOwnedLinkAndRetainsNativeExclusion(t *testing.T) {
	for _, variant := range []string{"removed", "live-link", "override", "enabled", "native-start", "engine-drift"} {
		t.Run(variant, func(t *testing.T) {
			host, files := openRCWireGuardMutexFixture(t)
			if variant != "live-link" {
				if err := files.Remove("etc/init.d/" + ownedOpenRCWireGuardService); err != nil {
					t.Fatal(err)
				}
			}
			if variant == "live-link" {
				if _, _, _, err := observeLineageOpenRCHost(t.Context(), host, nil); err == nil {
					t.Fatal("live owned service link was treated as retired lineage")
				}
				return
			}
			_, inputs, marker, err := observeLineageOpenRCHost(t.Context(), host, nil)
			if err != nil {
				t.Fatal(err)
			}
			mutex, err := acquireOpenRCWireGuardMutexAt(t.Context(), host, marker)
			if err != nil {
				t.Fatal(err)
			}
			guard := &WireGuardLineageGuard{manager: "openrc", openrc: host, inputs: inputs, mutex: mutex}
			t.Cleanup(func() {
				if err := guard.Close(); err != nil {
					t.Error(err)
				}
			})
			switch variant {
			case "removed":
				if err := files.MkdirAll("etc/conf.d/"+wireguardstate.LineageRetirementArchiveDirectoryName, 0700); err != nil {
					t.Fatal(err)
				}
			case "override":
				nativeOpenRCWrite(t, host, "etc/conf.d/"+ownedOpenRCWireGuardService, "start_pre() { return 0; }\n", 0600)
			case "enabled":
				if err := files.Symlink("/etc/init.d/wg-quick", "etc/runlevels/default/"+ownedOpenRCWireGuardService); err != nil {
					t.Fatal(err)
				}
			case "native-start":
				nativeOpenRCWrite(t, host, "run/openrc/started/"+ownedOpenRCWireGuardService, "", 0600)
			case "engine-drift":
				nativeOpenRCWrite(t, host, "etc/init.d/wg-quick", "changed provider", 0755)
			}
			if err := guard.Revalidate(t.Context()); (err == nil) != (variant == "removed") {
				t.Fatal("unexpected OpenRC archival admission", variant, err)
			}
		})
	}
}
