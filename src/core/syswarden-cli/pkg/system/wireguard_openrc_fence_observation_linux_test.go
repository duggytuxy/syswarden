//go:build linux

package system

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"syswarden-cli/pkg/wireguardstate"
	"testing"
)

// Synthetic canonical v1 configuration, never used on the host system.
func openRCFenceOwnedServerFixture() []byte {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	return []byte(fmt.Sprintf(`[Interface]
Address = 10.66.0.1/16
ListenPort = 51820
PrivateKey = %s
PostUp = /usr/sbin/nft 'create table inet syswarden_wg { comment "syswarden-wg-v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; }; add chain inet syswarden_wg prerouting { type nat hook prerouting priority dstnat; }; add chain inet syswarden_wg postrouting { type nat hook postrouting priority srcnat; }; add chain inet syswarden_wg forward { type filter hook forward priority 0; policy accept; }; add rule inet syswarden_wg postrouting oifname "ens3" masquerade; add rule inet syswarden_wg forward iifname "wg-syswarden" accept; add rule inet syswarden_wg forward oifname "wg-syswarden" accept'
PostDown = /usr/bin/true

[Peer]
PublicKey = %s
PresharedKey = %s
AllowedIPs = 10.66.0.2/32
`, key, key, key))
}

func openRCFenceObservationFixture(t *testing.T) (nativeOpenRCObserver, *os.Root, *openRCWireGuardMutex, wireguardstate.OpenRCPolicyFenceSnapshot) {
	t.Helper()
	host, files := openRCWireGuardMutexFixture(t)
	for _, name := range []string{"etc/wireguard/clients", "etc/sysctl.d"} {
		if err := files.MkdirAll(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	// The existing link belongs only to this temporary synthetic fixture.
	if err := files.Remove("etc/init.d/" + ownedOpenRCWireGuardService); err != nil {
		t.Fatal(err)
	}
	contents := map[string][]byte{
		wireguardstate.ServerConfigurationPath:     openRCFenceOwnedServerFixture(),
		wireguardstate.ClientConfigurationPath:     []byte("synthetic private client material\n"),
		wireguardstate.ForwardingConfigurationPath: []byte("net.ipv4.ip_forward = 1\n"),
	}
	publication, err := wireguardstate.StageOwnedArtifacts(host.root, contents, host.uid, host.gid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := publication.Rollback(); err != nil {
			t.Error(err)
		}
	})
	if err := publication.PlanOpenRCServiceLink(); err != nil {
		t.Fatal(err)
	}
	if err := publication.Publish(); err != nil {
		t.Fatal(err)
	}
	manifest, err := wireguardstate.CaptureManifest(host.root, host.uid, host.gid)
	if err != nil {
		t.Fatal(err)
	}
	link, err := publication.CreateOpenRCServiceLink()
	if err != nil {
		t.Fatal(err)
	}
	manifest.OpenRCServiceLink = &link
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
	policy, err := wireguardstate.InspectOwnedPolicy(host.root, host.uid, host.gid)
	if err != nil {
		t.Fatal(err)
	}
	mutex, err := acquireOpenRCWireGuardMutex(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := mutex.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := wireguardstate.BeginOpenRCPolicyFence(host.root, policy, strings.Repeat("a", 64), host.uid, host.gid); err != nil {
		t.Fatal(err)
	}
	fence, err := wireguardstate.InspectOpenRCPolicyFence(host.root, host.uid, host.gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := wireguardstate.ContinueOpenRCPolicyFence(host.root, fence, host.uid, host.gid); err != nil {
		t.Fatal(err)
	}
	fence, err = wireguardstate.InspectOpenRCPolicyFence(host.root, host.uid, host.gid)
	if err != nil {
		t.Fatal(err)
	}
	return host, files, mutex, fence
}

func TestOpenRCWireGuardFencedObservationRequiresRetainedProductInode(t *testing.T) {
	for _, variant := range []string{"bound", "no-mutex", "unbound-claim", "replaced", "runlevel-override"} {
		t.Run(variant, func(t *testing.T) {
			host, files, mutex, fence := openRCFenceObservationFixture(t)
			if _, err := captureInactiveOpenRCWireGuardWithMutex(host, mutex); err == nil {
				t.Fatal("ordinary observer accepted a configuration override")
			}
			switch variant {
			case "no-mutex":
				mutex = nil
			case "unbound-claim":
				fence = wireguardstate.OpenRCPolicyFenceSnapshot{Published: true}
			case "replaced":
				name := strings.TrimPrefix(wireguardstate.OpenRCPolicyFencePath, "/")
				if err := files.Rename(name, name+".original"); err != nil {
					t.Fatal(err)
				}
				if err := files.WriteFile(name, []byte(wireguardstate.OpenRCPolicyFenceContent), 0600); err != nil {
					t.Fatal(err)
				}
			case "runlevel-override":
				if err := files.WriteFile("etc/conf.d/"+ownedOpenRCWireGuardService+".default", []byte("start_pre() { return 0; }\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			proof, err := captureInactiveOpenRCWireGuardWithFence(host, mutex, &fence)
			if (err == nil) != (variant == "bound") {
				t.Fatal("wrong fence observation result", err)
			}
			if err == nil && proof["etc/conf.d/"+ownedOpenRCWireGuardService].identity == nil {
				t.Fatal("fence inode is absent from service proof")
			}
		})
	}
}
