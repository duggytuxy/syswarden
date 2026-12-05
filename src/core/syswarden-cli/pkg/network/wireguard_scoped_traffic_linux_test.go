//go:build linux

package network

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"syswarden-cli/pkg/wireguardstate"
)

// This helper is limited to synthetic isolated network probes. It never reads
// product keys or sends data outside the disposable network namespace.
func TestWireGuardScopedTrafficHelper(t *testing.T) {
	mode := os.Getenv("SYSWARDEN_WG_TRAFFIC_HELPER")
	if mode == "" {
		t.Skip("isolated traffic helper only")
	}
	if os.Getenv("SYSWARDEN_WG_TRAFFIC_NATIVE") != "isolated-container-v1" || os.Geteuid() != 0 {
		t.Fatal("missing isolated helper authority")
	}
	switch mode {
	case "listen":
		address := os.Getenv("SYSWARDEN_WG_TRAFFIC_ADDRESS")
		if address != "198.18.0.2:18080" && address != "10.66.66.2:18081" {
			t.Fatal("unsupported fixture listener")
		}
		listener, err := net.Listen("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := listener.Close(); err != nil {
				t.Error(err)
			}
		}()
		fmt.Println("WG-TRAFFIC-READY")
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
				_ = conn.Close()
				t.Fatal(err)
			}
			request := make([]byte, len("fixture-probe\n"))
			_, readErr := io.ReadFull(conn, request)
			if readErr == nil && string(request) == "fixture-probe\n" {
				host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
				if err == nil {
					_, err = fmt.Fprintf(conn, "WG-TRAFFIC-REMOTE=%s\n", host)
				}
				if err != nil {
					_ = conn.Close()
					t.Fatal(err)
				}
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
		}
	case "probe":
		address := os.Getenv("SYSWARDEN_WG_TRAFFIC_ADDRESS")
		if address != "198.18.0.2:18080" && address != "10.66.66.2:18081" {
			t.Fatal("unsupported fixture target")
		}
		dialer := net.Dialer{Timeout: 800 * time.Millisecond}
		if os.Getenv("SYSWARDEN_WG_TRAFFIC_SPOOF") == "1" {
			dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP("10.66.66.99")}
		}
		conn, err := dialer.DialContext(t.Context(), "tcp4", address)
		if err != nil {
			t.Fatal("fixture connection refused", err)
		}
		defer func() {
			if err := conn.Close(); err != nil {
				t.Error(err)
			}
		}()
		if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "fixture-probe\n"); err != nil {
			t.Fatal(err)
		}
		response, err := io.ReadAll(io.LimitReader(conn, 128))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(response), "WG-TRAFFIC-REMOTE=") {
			t.Fatal("missing fixture response")
		}
		fmt.Print(string(response))
	default:
		t.Fatal("unsupported fixture helper")
	}
}

// This qualifies actual encrypted traffic under the generated v2 rules. It is
// not a substitute for native service-start fencing or migration acceptance.
func TestWireGuardScopedPolicyEncryptedTrafficNative(t *testing.T) {
	if os.Getenv("SYSWARDEN_WG_TRAFFIC_NATIVE") != "isolated-container-v1" {
		t.Skip("requires disposable rootless network lab")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	original := os.Getenv("SYSWARDEN_WG_TRAFFIC_HOST_NETNS")
	if err != nil || original == "" || current == original || os.Geteuid() != 0 {
		t.Fatal("refusing traffic mutation outside isolated namespace")
	}
	if _, err := os.Stat("/run/.containerenv"); err != nil {
		t.Fatal("disposable container marker absent")
	}
	forward, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil || strings.TrimSpace(string(forward)) != "1" {
		t.Fatal("fixture must configure namespace-only forwarding before startup")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	tools := map[string]string{}
	for _, name := range []string{"ip", "wg", "nft", "nsenter"} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		tools[name] = path
	}
	run := func(name string, args ...string) ([]byte, error) {
		bounded, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		program := tools[name]
		// ip netns exec remounts /sys, which is unavailable in the rootless
		// lab. Enter only the already created network namespace instead.
		if name == "ip" && len(args) >= 2 && args[0] == "-n" {
			program = tools["nsenter"]
			args = append([]string{"--net=/run/netns/" + args[1], "--", tools["ip"]}, args[2:]...)
		} else if name == "ip" && len(args) >= 4 && args[0] == "netns" && args[1] == "exec" {
			program = tools["nsenter"]
			args = append([]string{"--net=/run/netns/" + args[2], "--"}, args[3:]...)
		}
		command := exec.CommandContext(bounded, program, args...) // #nosec G204 -- fixed fixture tools and test-owned arguments in an attested isolated namespace
		command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		return command.CombinedOutput()
	}
	must := func(name string, args ...string) []byte {
		out, err := run(name, args...)
		if err != nil {
			t.Fatalf("fixture %s %v failed: %s (%v)", name, args, out, err)
		}
		return out
	}
	if output := must("ip", "netns", "list"); len(bytes.TrimSpace(output)) != 0 {
		t.Fatal("namespace fixture is not empty")
	}
	if output := must("nft", "-j", "list", "tables"); bytes.Contains(output, []byte(`"table"`)) {
		t.Fatal("firewall fixture is not empty")
	}
	for _, name := range []string{"wgwan", "wgpeer", "wglan"} {
		must("ip", "netns", "add", name)
		t.Cleanup(func() {
			cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cleanupCancel()
			command := exec.CommandContext(cleanupContext, tools["ip"], "netns", "delete", name) // #nosec G204 -- delete only the fixed private namespace created successfully by this test
			if output, err := command.CombinedOutput(); err != nil {
				t.Errorf("private namespace cleanup failed: %s (%v)", output, err)
			}
		})
		must("ip", "-n", name, "link", "set", "lo", "up")
	}
	for _, link := range []struct{ name, ns, server, peer string }{
		{"wan0", "wgwan", "198.18.0.1/24", "198.18.0.2/24"},
		{"transport0", "wgpeer", "198.19.0.1/24", "198.19.0.2/24"},
		{"lan0", "wglan", "192.0.2.1/24", "192.0.2.2/24"},
	} {
		must("ip", "link", "add", link.name, "type", "veth", "peer", "name", link.name+"p")
		must("ip", "link", "set", link.name+"p", "netns", link.ns)
		must("ip", "addr", "add", link.server, "dev", link.name)
		must("ip", "link", "set", link.name, "up")
		must("ip", "-n", link.ns, "addr", "add", link.peer, "dev", link.name+"p")
		must("ip", "-n", link.ns, "link", "set", link.name+"p", "up")
	}
	must("ip", "-n", "wgwan", "route", "add", "192.0.2.0/24", "via", "198.18.0.1")
	must("ip", "-n", "wglan", "route", "add", "default", "via", "192.0.2.1")
	keyDirectory := t.TempDir()
	public := map[string]string{}
	for _, name := range []string{"server", "client"} {
		private, err := run("wg", "genkey")
		if err != nil {
			t.Fatal("fixture key generation failed")
		}
		if err := os.WriteFile(filepath.Join(keyDirectory, name), private, 0600); err != nil {
			t.Fatal(err)
		}
		command := exec.CommandContext(ctx, tools["wg"], "pubkey") // #nosec G204 -- fixed native public-key derivation from a synthetic private fixture key
		command.Stdin = bytes.NewReader(private)
		wire, err := command.Output()
		clear(private)
		if err != nil {
			t.Fatal("fixture public key derivation failed")
		}
		public[name] = strings.TrimSpace(string(wire))
	}
	psk, err := run("wg", "genpsk")
	if err != nil {
		t.Fatal("fixture preshared key generation failed")
	}
	pskPath := filepath.Join(keyDirectory, "preshared")
	if err := os.WriteFile(pskPath, psk, 0600); err != nil {
		t.Fatal(err)
	}
	clear(psk)
	must("ip", "link", "add", "wg-syswarden", "type", "wireguard")
	must("ip", "addr", "add", "10.66.66.1/24", "dev", "wg-syswarden")
	must("wg", "set", "wg-syswarden", "private-key", filepath.Join(keyDirectory, "server"), "listen-port", "51888", "peer", public["client"], "preshared-key", pskPath, "allowed-ips", "10.66.66.2/32")
	must("ip", "link", "set", "wg-syswarden", "up")
	must("ip", "-n", "wgpeer", "link", "add", "wg-client", "type", "wireguard")
	must("ip", "-n", "wgpeer", "addr", "add", "10.66.66.2/24", "dev", "wg-client")
	must("ip", "netns", "exec", "wgpeer", tools["wg"], "set", "wg-client", "private-key", filepath.Join(keyDirectory, "client"), "peer", public["server"], "preshared-key", pskPath, "allowed-ips", "10.66.66.0/24,198.18.0.0/24", "endpoint", "198.19.0.1:51888")
	must("ip", "-n", "wgpeer", "link", "set", "wg-client", "up")
	must("ip", "-n", "wgpeer", "route", "add", "198.18.0.0/24", "dev", "wg-client")
	must("nft", `add table inet operator_probe; add chain inet operator_probe forward { type filter hook forward priority 10; policy accept; }; add rule inet operator_probe forward ip saddr 203.0.113.55 drop comment "unrelated-administrator-rule"`)
	operatorBefore := must("nft", "-a", "-j", "list", "table", "inet", "operator_probe")
	identity := wireguardstate.ServerConfigurationIdentity{NFTPath: tools["nft"], OwnershipToken: strings.Repeat("7", 64), ActiveInterface: "wan0", IPv4Subnet: "10.66.66.0/24", PolicyVersion: 2}
	rendered := wireguardstate.ScopedServerPostUp(identity)
	batch := strings.TrimSuffix(strings.TrimPrefix(rendered, tools["nft"]+" '"), "'")
	must("nft", batch)
	helper := func(namespace, mode, address string, extra ...string) *exec.Cmd {
		command := exec.CommandContext(ctx, tools["nsenter"], "--net=/run/netns/"+namespace, "--", binary, "-test.run=^TestWireGuardScopedTrafficHelper$", "-test.timeout=60s") // #nosec G204 -- current fixture binary in fixed child namespaces with bounded synthetic helper roles
		command.Env = append([]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "GOMAXPROCS=1", "SYSWARDEN_WG_TRAFFIC_NATIVE=isolated-container-v1", "SYSWARDEN_WG_TRAFFIC_HELPER=" + mode, "SYSWARDEN_WG_TRAFFIC_ADDRESS=" + address}, extra...)
		return command
	}
	for _, listener := range []struct{ ns, address string }{{"wgwan", "198.18.0.2:18080"}, {"wgpeer", "10.66.66.2:18081"}} {
		child := helper(listener.ns, "listen", listener.address)
		stdout, err := child.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
		reader := bufio.NewReader(stdout)
		ready, err := reader.ReadString('\n')
		if err != nil || ready != "WG-TRAFFIC-READY\n" {
			t.Fatal("fixture listener did not initialize", err)
		}
	}
	probe := func(namespace, address, expected string, extra ...string) {
		output, err := helper(namespace, "probe", address, extra...).CombinedOutput()
		if expected == "" {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || !bytes.Contains(output, []byte("fixture connection refused")) {
				t.Fatalf("unexpected forbidden-route result: %v", err)
			}
			return
		}
		if err != nil || !bytes.Contains(output, []byte("WG-TRAFFIC-REMOTE="+expected+"\n")) {
			t.Fatalf("authenticated routing probe failed: %s (%v)", output, err)
		}
	}
	must("ip", "-n", "wgpeer", "addr", "add", "10.66.66.99/24", "dev", "wg-client")
	for _, shared := range []bool{false, true} {
		if shared {
			must("nft", `add table inet filter; add chain inet filter forward { type filter hook forward priority 0; policy drop; }; add rule inet filter forward iifname "lan0" oifname "wan0" accept comment "administrator-lan-egress"; add rule inet filter forward iifname "wan0" oifname "lan0" ct state { established, related } accept comment "administrator-lan-replies"`)
			identity.SharedForward = true
			must("nft", strings.TrimPrefix(wireguardstate.ScopedSharedForwardPostUpSuffix(identity), "; "))
		}
		probe("wgpeer", "198.18.0.2:18080", "198.18.0.1")
		handshake := strings.Fields(string(must("wg", "show", "wg-syswarden", "latest-handshakes")))
		if len(handshake) != 2 || handshake[0] != public["client"] || handshake[1] == "0" {
			t.Fatal("no authenticated native WireGuard handshake")
		}
		probe("wglan", "198.18.0.2:18080", "192.0.2.2")
		probe("wglan", "10.66.66.2:18081", "")
		probe("wgpeer", "198.18.0.2:18080", "", "SYSWARDEN_WG_TRAFFIC_SPOOF=1")
	}
	operatorAfter := must("nft", "-a", "-j", "list", "table", "inet", "operator_probe")
	if !bytes.Equal(operatorBefore, operatorAfter) {
		t.Fatal("unrelated administrator policy changed")
	}
	t.Log("Private and shared-chain policies passed: authenticated VPN egress is NATed; LAN forwarding keeps its source; LAN-to-VPN and peer source spoofing are refused; unrelated policy is unchanged")
}
