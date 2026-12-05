//go:build linux

package network

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syswarden-cli/pkg/wireguardstate"
	"testing"
)

// This fixture only constructs a canonical earlier product policy inside an
// explicitly selected disposable native namespace. A separate harness invokes
// the public CLI, actual OpenRC, native firewall and traffic checks.
func TestOwnedWireGuardNativeMigrationFixture(t *testing.T) {
	mode := os.Getenv("SYSWARDEN_WG_POLICY_NATIVE_FIXTURE")
	if mode != "isolated-rootless-v1" && mode != "isolated-vm-v1" {
		t.Skip("requires disposable native WireGuard migration laboratory")
	}
	if runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 || os.Getpid() <= 1 {
		t.Fatal("fixture requires an AMD64 remapped-root child")
	}
	if mode == "isolated-vm-v1" {
		requireOwnedWireGuardNativeVM(t)
	} else {
		for _, name := range []string{"uid_map", "gid_map"} {
			raw, err := os.ReadFile("/proc/self/" + name) // #nosec G304 -- Read only the two fixed /proc/self UID/GID mapping files that verify the disposable namespace.
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			var end uint64
			for i, line := range lines {
				fields := strings.Fields(line)
				if len(fields) != 3 {
					t.Fatal("ambiguous identity namespace")
				}
				inside, e1 := strconv.ParseUint(fields[0], 10, 32)
				outside, e2 := strconv.ParseUint(fields[1], 10, 32)
				count, e3 := strconv.ParseUint(fields[2], 10, 32)
				if e1 != nil || e2 != nil || e3 != nil || outside == 0 || count == 0 || inside < end || inside+count > 1<<32 || outside+count > 1<<32 || i == 0 && inside != 0 {
					t.Fatal("initial or overlapping identity namespace refused")
				}
				end = inside + count
			}
		}
	}
	manager := os.Getenv("SYSWARDEN_WG_POLICY_NATIVE_MANAGER")
	if manager == "" {
		manager = "openrc"
	}
	init, err := os.Readlink("/proc/1/exe")
	if err != nil || (manager != "openrc" && manager != "systemd") || manager == "openrc" && init != "/sbin/openrc-init" || manager == "systemd" && (mode != "isolated-vm-v1" || init != "/usr/lib/systemd/systemd" && init != "/lib/systemd/systemd") {
		t.Fatal("fixture requires its exact isolated native manager")
	}
	root, err := os.OpenRoot("/root/lab")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	marker, err := root.ReadFile(".owned-policy-native-v1")
	if err != nil || string(marker) != "SYSWARDEN-ISOLATED-OWNED-POLICY-V1\n" {
		t.Fatal("private fixture marker is absent")
	}
	inventory, err := wireguardstate.Inspect("/")
	if err != nil || !inventory.Empty() {
		t.Fatal("fixture requires absent product policy", err)
	}
	input := validWireGuardRenderInput()
	input.LegacyPolicy = true
	switch os.Getenv("SYSWARDEN_WG_POLICY_NATIVE_SHARED_FORWARD") {
	case "", "0":
	case "1":
		input.SharedForward = true
	default:
		t.Fatal("unsupported private shared forwarding fixture")
	}
	input.ActiveIf = "uplink0"
	input.EndpointIP = "192.0.2.1"
	input.NFTPath = "/usr/sbin/nft"
	input.TruePath = "/bin/true"
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		t.Fatal(err)
	}
	input.ServerPriv = base64.StdEncoding.EncodeToString(serverKey.Bytes())
	input.ServerPub = base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes())
	input.ClientPriv = base64.StdEncoding.EncodeToString(clientKey.Bytes())
	input.ClientPub = base64.StdEncoding.EncodeToString(clientKey.PublicKey().Bytes())
	input.PresharedKey = base64.StdEncoding.EncodeToString(psk)
	server, client, err := renderWireGuardConfigurations(input)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := wireguardstate.StageOwnedArtifacts("/", map[string][]byte{wireguardstate.ServerConfigurationPath: []byte(server), wireguardstate.ClientConfigurationPath: []byte(client), wireguardstate.ForwardingConfigurationPath: []byte("net.ipv4.ip_forward = 1\n")}, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := publication.Rollback(); err != nil {
			t.Error(err)
		}
	}()
	if manager == "openrc" {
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
	if manager == "openrc" {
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
	if _, err := wireguardstate.InspectOwnedPolicy("/", 0, 0); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"original-server": server, "original-client": client, "client-private": input.ClientPriv + "\n", "server-public": input.ServerPub + "\n", "client-public": input.ClientPub + "\n", "preshared": input.PresharedKey + "\n"} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("fixture evidence already exists", name, err)
		}
		if err := root.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// Kernel reboot coverage uses a separate QEMU guest with a private root disk,
// no network devices and an exact per-case boot/DMI identity. Its initial UID
// namespace is permitted only under this independent disposable-guest gate.
func requireOwnedWireGuardNativeVM(t *testing.T) {
	t.Helper()
	product, err := os.ReadFile("/sys/class/dmi/id/product_name")
	if err != nil {
		t.Fatal("private VM product identity is unavailable", err)
	}
	bootIdentity := "syswarden_wg_oracle="
	switch string(product) {
	case "SysWarden WireGuard Native Oracle\n":
	case "SysWarden Alma Native Oracle\n":
		bootIdentity = "syswarden_alma_oracle="
		enforcing, err := os.ReadFile("/sys/fs/selinux/enforce")
		if err != nil || string(enforcing) != "1" {
			t.Fatal("AlmaLinux fixture requires enforcing SELinux", err)
		}
	default:
		t.Fatal("fixture requires the private QEMU product identity")
	}
	for name, expected := range map[string]string{
		"/sys/class/dmi/id/sys_vendor": "SysWarden Local Validation\n",
	} {
		data, err := os.ReadFile(name) // #nosec G304 -- Read only the fixed QEMU DMI sys_vendor path to verify the disposable guest identity.
		if err != nil || string(data) != expected {
			t.Fatal("fixture requires the private QEMU guest identity", err)
		}
	}
	identity, err := os.ReadFile("/root/lab/vm-uuid")
	if err != nil {
		t.Fatal(err)
	}
	uuid := strings.TrimSuffix(string(identity), "\n")
	if len(uuid) != 36 || strings.Count(uuid, "-") != 4 || strings.Trim(uuid, "0123456789abcdef-") != "" {
		t.Fatal("invalid private VM identity")
	}
	actual, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil || strings.ToLower(strings.TrimSpace(string(actual))) != uuid {
		t.Fatal("private VM UUID differs", err)
	}
	commandLine, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, field := range strings.Fields(string(commandLine)) {
		if field == bootIdentity+uuid {
			count++
		}
	}
	if count != 1 {
		t.Fatal("missing exact private VM boot identity")
	}
	if _, err := os.Stat("/run/.containerenv"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("native VM fixture refuses container execution")
	}
}
