//go:build linux

package network

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syswarden-cli/pkg/wireguardstate"
	"testing"
)

// This bounded fixture prepares ordinary artifact removal or a new inactive
// ownership generation. A separate disposable-kernel harness exercises the
// unchanged public archival CLI, actual service manager and reboot boundaries.
// It does not stand in for uninstall or native package removal qualification.
func TestWireGuardLineageNativeArtifactLifecycle(t *testing.T) {
	mode := os.Getenv("SYSWARDEN_WG_LINEAGE_NATIVE_FIXTURE")
	if mode != "remove-inactive" && mode != "fresh-inactive" {
		t.Skip("requires a disposable native lineage laboratory")
	}
	if runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 || os.Getpid() <= 1 {
		t.Fatal("fixture requires an AMD64 root child in its private VM")
	}
	requireOwnedWireGuardNativeVM(t)
	marker, err := os.ReadFile("/root/lab/.owned-policy-native-v1")
	if err != nil || string(marker) != "SYSWARDEN-ISOLATED-OWNED-POLICY-V1\n" {
		t.Fatal("private fixture marker absent", err)
	}
	if _, err := os.Stat("/sys/class/net/wg-syswarden"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fixture requires inactive VPN", err)
	}
	if mode == "remove-inactive" {
		policy, err := wireguardstate.InspectOwnedPolicy("/", 0, 0)
		if err != nil || policy.Source.PolicyVersion != 2 || policy.SuccessorReceipt == nil {
			t.Fatal("exact completed policy required", err)
		}
		if err := CleanupOwnedWireGuardNFTState(); err != nil {
			t.Fatal(err)
		}
		if changed, err := wireguardstate.PrepareRemoval("/", 0, 0); err != nil || !changed {
			t.Fatal("ordinary artifact removal", err)
		}
		if _, err := wireguardstate.InspectLineageRetirement("/", 0, 0); err == nil {
			t.Fatal("unacknowledged removal debt admitted for archival")
		}
		output, err := exec.CommandContext(t.Context(), "sysctl", "--system").CombinedOutput()
		if err != nil {
			t.Fatal("native sysctl reconciliation", err, string(output))
		}
		if changed, err := wireguardstate.FinalizeRemoval("/", 0, 0); err != nil || !changed {
			t.Fatal("ordinary removal finalization", err)
		}
		if inventory, err := wireguardstate.Inspect("/"); err != nil || !inventory.Empty() {
			t.Fatal("active artifacts remain", err)
		}
		return
	}
	before, err := wireguardstate.InspectLineageRetirement("/", 0, 0)
	if err != nil || before.State != "complete" {
		t.Fatal("verified completed private archives required", err)
	}
	input := validWireGuardRenderInput()
	input.OwnershipToken = strings.Repeat("b", 64)
	input.ActiveIf, input.EndpointIP, input.TruePath = "uplink0", "192.0.2.1", "/bin/true"
	server, client, err := renderWireGuardConfigurations(input)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := wireguardstate.StageOwnedArtifacts("/", map[string][]byte{
		wireguardstate.ServerConfigurationPath:     []byte(server),
		wireguardstate.ClientConfigurationPath:     []byte(client),
		wireguardstate.ForwardingConfigurationPath: []byte("net.ipv4.ip_forward = 1\n"),
	}, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := publication.Rollback(); err != nil {
			t.Error(err)
		}
	}()
	if wireGuardIsAlpine() {
		if err := publication.PlanOpenRCServiceLink(); err != nil {
			t.Fatal(err)
		}
	}
	if err := publication.Publish(); err != nil {
		t.Fatal(err)
	}
	manifest, err := wireguardstate.CaptureManifest("/", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if wireGuardIsAlpine() {
		link, err := publication.CreateOpenRCServiceLink()
		if err != nil {
			t.Fatal(err)
		}
		manifest.OpenRCServiceLink = &link
	}
	staged, err := publication.StageManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := staged.Publish(); err != nil {
		t.Fatal(err)
	}
	if err := publication.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := wireguardstate.RefusePendingPolicyTransition("/"); err != nil {
		t.Fatal("private historical capsule blocked new generation", err)
	}
	policy, err := wireguardstate.InspectOwnedPolicy("/", 0, 0)
	if err != nil || policy.Source.OwnershipToken != input.OwnershipToken || policy.Source.PolicyVersion != 2 {
		t.Fatal("fresh ownership generation invalid", err)
	}
	if _, err := InspectWireGuardLineageRetirement(t.Context()); err == nil {
		t.Fatal("explicit archival review admitted a new live generation")
	}
	if _, err := os.Stat("/sys/class/net/wg-syswarden"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fresh publication activated VPN", err)
	}
}
