package config

import (
	"strings"
	"testing"
)

func TestCustomValidators(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		value   any
		tag     string
		wantErr bool
	}{
		{name: "empty optional port", value: "", tag: "port"},
		{name: "lowest port", value: "1", tag: "port"},
		{name: "highest port", value: "65535", tag: "port"},
		{name: "zero port", value: "0", tag: "port", wantErr: true},
		{name: "oversized port", value: "65536", tag: "port", wantErr: true},
		{name: "IPv4 CIDR", value: "192.0.2.0/24", tag: "cidr"},
		{name: "IPv6 CIDR", value: "2001:db8::/32", tag: "cidr"},
		{name: "host is not CIDR", value: "192.0.2.1", tag: "cidr", wantErr: true},
		{name: "IPv4", value: "192.0.2.1", tag: "ip"},
		{name: "IPv6", value: "2001:db8::1", tag: "ip"},
		{name: "invalid IP", value: "999.0.2.1", tag: "ip", wantErr: true},
		{name: "ASN prefixed", value: "AS64500", tag: "asn"},
		{name: "ASN numeric", value: "64500", tag: "asn"},
		{name: "invalid ASN", value: "AS-example", tag: "asn", wantErr: true},
		{name: "empty optional duration", value: "", tag: "duration"},
		{name: "duration", value: "24h", tag: "duration"},
		{name: "invalid duration", value: "daily", tag: "duration", wantErr: true},
		{name: "canonical LAN", value: []string{"10.0.0.0/8", "2001:db8::/32"}, tag: "canonical_cidr_slice"},
		{name: "LAN host bits", value: []string{"10.0.0.1/8"}, tag: "canonical_cidr_slice", wantErr: true},
		{name: "bounded whitelist", value: []string{"10.20.30.40", "192.0.2.0/24", "fd00:1234::/64"}, tag: "ip_or_cidr_slice"},
		{name: "retired zero whitelist host", value: []string{"0.0.0.0"}, tag: "ip_or_cidr_slice", wantErr: true},
		{name: "retired zero whitelist prefix", value: []string{"0.0.0.0/32"}, tag: "ip_or_cidr_slice", wantErr: true},
		{name: "other unsafe whitelist", value: []string{"127.0.0.1"}, tag: "ip_or_cidr_slice", wantErr: true},
		{name: "overbroad whitelist", value: []string{"8.8.0.0/16"}, tag: "ip_or_cidr_slice", wantErr: true},
		{name: "whitelist shell payload", value: []string{"192.0.2.1;flush"}, tag: "ip_or_cidr_slice", wantErr: true},
		{name: "bounded HA peers", value: []string{"10.20.30.7", "10.20.30.0/24", "fd00:20:30::7", "fd00:20:30::/64"}, tag: "ha_peer_slice"},
		{name: "broad IPv4 HA peer", value: []string{"10.20.30.0/23"}, tag: "ha_peer_slice", wantErr: true},
		{name: "broad IPv6 HA peer", value: []string{"fd00:20:30::/63"}, tag: "ha_peer_slice", wantErr: true},
		{name: "HA peer host bits", value: []string{"10.20.30.7/24"}, tag: "ha_peer_slice", wantErr: true},
		{name: "mapped HA peer", value: []string{"::ffff:192.0.2.10"}, tag: "ha_peer_slice", wantErr: true},
		{name: "zoned HA peer", value: []string{"fe80::1%eth0"}, tag: "ha_peer_slice", wantErr: true},
		{name: "country list", value: []string{"be", "FR"}, tag: "country_code_slice"},
		{name: "supported country without allocations", value: []string{"bv"}, tag: "country_code_slice"},
		{name: "unsupported EU pseudo-country", value: []string{"eu"}, tag: "country_code_slice", wantErr: true},
		{name: "unsupported unknown pseudo-country", value: []string{"zz"}, tag: "country_code_slice", wantErr: true},
		{name: "long country", value: []string{"BEL"}, tag: "country_code_slice", wantErr: true},
		{name: "maximum ASN", value: []string{"AS4294967295"}, tag: "asn_slice"},
		{name: "negative ASN", value: []string{"AS-1"}, tag: "asn_slice", wantErr: true},
		{name: "oversized ASN", value: []string{"4294967296"}, tag: "asn_slice", wantErr: true},
		{name: "interfaces", value: "eth0,ens3.10", tag: "interface_list"},
		{name: "interface command injection", value: "eth0;flush ruleset", tag: "interface_list", wantErr: true},
		{name: "HTTPS URL", value: "https://feeds.example.invalid/list.txt", tag: "https_url_optional"},
		{name: "HTTP URL", value: "http://feeds.example.invalid/list.txt", tag: "https_url_optional", wantErr: true},
		{name: "URL userinfo", value: "https://user:secret@example.invalid/hook", tag: "https_url_optional", wantErr: true}, // #nosec G101 -- deliberate invalid userinfo fixture contains no real credential
		{name: "SHA-256", value: strings.Repeat("a", 64), tag: "sha256_optional"},
		{name: "short digest", value: "sha256:abcd", tag: "sha256_optional", wantErr: true},
		{name: "absolute CA", value: "/etc/syswarden/ca.pem", tag: "absolute_path"},
		{name: "relative CA", value: "../../ca.pem", tag: "absolute_path", wantErr: true},
		{name: "absolute log glob", value: "/var/log/nginx/*.log", tag: "log_path_optional"},
		{name: "log newline", value: "/var/log/access.log\nmodule(load=\"evil\")", tag: "log_path_optional", wantErr: true},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			err := validate.Var(test.value, test.tag)
			if (err != nil) != test.wantErr {
				t.Fatalf("validate.Var(%v, %q) error = %v, wantErr %t", test.value, test.tag, err, test.wantErr)
			}
		})
	}
}

func TestValidateConfigRejectsUnsupportedGeoIPCountriesBeforePolicyMutation(t *testing.T) {
	base := &ModularConfig{}
	base.Core.ConfigDir = "/etc/syswarden/config/modules"
	base.Core.LogLevel = "INFO"
	base.Core.FirewallBackend = "keep"
	base.Core.SSHPort = "2222"
	base.Network.Wireguard.Port = "51820"
	base.Network.Wireguard.Subnet = "10.10.0.0/24"
	base.Security.Compliance.CheckInterval = "24h"
	base.WAAP.EnforcementMode = "enforcing"
	base.WAAP.BruteforceThreshold = 5
	base.WAAP.BruteforceWindowSeconds = 60
	base.Integrations.HA.PeerPort = 62026

	blocked := *base
	blocked.Network.Geo.BlockedCountries = []string{"eu"}
	if err := validateConfig(&blocked); err == nil || err.Error() != `network.geo.blocked_countries: unsupported ISO 3166 alpha-2 country code "eu"` {
		t.Fatalf("unsupported blocked country error = %v", err)
	}

	allowed := *base
	allowed.Network.Geo.AllowedCountries = []string{"zz"}
	if err := validateConfig(&allowed); err == nil || err.Error() != `network.geo.allowed_countries: unsupported ISO 3166 alpha-2 country code "zz"` {
		t.Fatalf("unsupported allowed country error = %v", err)
	}

	validEmptyAllocation := *base
	validEmptyAllocation.Network.Geo.BlockedCountries = []string{"bv"}
	if err := validateConfig(&validEmptyAllocation); err != nil {
		t.Fatalf("supported empty-allocation country was rejected: %v", err)
	}
}

func TestValidateConfigContract_SW_CFG_002(t *testing.T) {
	valid := &ModularConfig{}
	valid.Core.ConfigDir = "/etc/syswarden/config/modules"
	valid.Core.LogLevel = "INFO"
	valid.Core.FirewallBackend = "keep"
	valid.Core.SSHPort = "2222"
	valid.Network.Wireguard.Port = "51820"
	valid.Network.Wireguard.Subnet = "10.10.0.0/24"
	valid.Security.Compliance.CheckInterval = "24h"
	valid.WAAP.EnforcementMode = "enforcing"
	valid.WAAP.BruteforceThreshold = 5
	valid.WAAP.BruteforceWindowSeconds = 60
	valid.Integrations.HA.PeerPort = 62026

	if err := validateConfig(valid); err != nil {
		t.Fatalf("valid modular configuration was rejected: %v", err)
	}

	wireGuardBackendMismatch := *valid
	wireGuardBackendMismatch.Network.Wireguard.Enabled = true
	if err := validateConfig(&wireGuardBackendMismatch); err == nil || !strings.Contains(err.Error(), "requires core.firewall_backend=nftables") {
		t.Fatalf("WireGuard backend mismatch error = %v", err)
	}
	wireGuardBackendMismatch.Core.FirewallBackend = "nftables"
	if err := validateConfig(&wireGuardBackendMismatch); err != nil {
		t.Fatalf("nftables-backed WireGuard configuration was rejected: %v", err)
	}

	invalid := *valid
	invalid.Core.SSHPort = "65536"
	if err := validateConfig(&invalid); err == nil {
		t.Fatal("modular configuration accepted an invalid SSH port")
	}

	invalid = *valid
	invalid.Integrations.Wazuh.Enabled = true
	if err := validateConfig(&invalid); err == nil {
		t.Fatal("modular configuration accepted enabled Wazuh without a manager endpoint")
	}

	invalid = *valid
	invalid.Integrations.SIEM.Port = "70000"
	if err := validateConfig(&invalid); err == nil {
		t.Fatal("modular configuration accepted an invalid SIEM port")
	}

	invalid = *valid
	invalid.Security.Honeyports = []string{"23", "not-a-port"}
	if err := validateConfig(&invalid); err == nil {
		t.Fatal("modular configuration accepted an invalid honeyport")
	}

	invalid = *valid
	invalid.SchemaVersion = CurrentSchemaVersion + 1
	if err := validateConfig(&invalid); err == nil {
		t.Fatal("modular configuration accepted an unsupported schema version")
	}

	invalid = *valid
	invalid.Integrations.SIEM.Enabled = true
	invalid.Integrations.SIEM.IP = "192.0.2.20"
	invalid.Integrations.SIEM.Port = "6514"
	invalid.Integrations.SIEM.Protocol = "tls"
	if err := validateConfig(&invalid); err == nil {
		t.Fatal("modular configuration accepted TLS SIEM without a CA path")
	}

	invalid = *valid
	invalid.Integrations.Webhooks.Enabled = true
	if err := validateConfig(&invalid); err == nil {
		t.Fatal("modular configuration accepted enabled webhooks without an HTTPS endpoint")
	}

	digest := "sha256:" + strings.Repeat("a", 64)
	pinned := *valid
	pinned.Network.Blocklists.ListChoice = ThreatListCustom
	pinned.Network.Blocklists.CustomURL = "https://feeds.example.invalid/deny-v4.txt"
	pinned.Network.Blocklists.CustomHash = digest
	if err := validateConfig(&pinned); err != nil {
		t.Fatalf("modular configuration rejected a pinned custom blocklist: %v", err)
	}

	for _, blocklists := range []BlocklistsConfig{
		{ListChoice: ThreatListCustom, CustomURL: "https://feeds.example.invalid/deny-v4.txt"},
		{ListChoice: ThreatListCustom, CustomURL6: "https://feeds.example.invalid/deny-v6.txt"},
		{ListChoice: ThreatListCustom, CustomURL: "https://feeds.example.invalid/deny-v4.txt", CustomHash: digest, CustomURL6: "https://feeds.example.invalid/deny-v6.txt"},
		{ListChoice: ThreatListNone, CustomURL: "https://feeds.example.invalid/deny-v4.txt"},
		{ListChoice: ThreatListNone, CustomHash: digest},
		{ListChoice: ThreatListNone, CustomHash6: digest},
		{ListChoice: ThreatListNone, CustomURL: "https://feeds.example.invalid/deny-v4.txt", CustomHash6: digest},
	} {
		candidate := *valid
		candidate.Network.Blocklists = blocklists
		if err := validateConfig(&candidate); err == nil {
			t.Fatalf("modular configuration accepted an unpaired custom blocklist: %#v", blocklists)
		}
	}
}

func TestValidateHARequiresTokenAndBoundedPeerCIDRs(t *testing.T) {
	base := &ModularConfig{}
	base.Core.ConfigDir = "/etc/syswarden/config/modules"
	base.Core.LogLevel = "INFO"
	base.Core.FirewallBackend = "keep"
	base.Core.SSHPort = "2222"
	base.Network.Wireguard.Port = "51820"
	base.Network.Wireguard.Subnet = "10.10.0.0/24"
	base.Security.Compliance.CheckInterval = "24h"
	base.WAAP.EnforcementMode = "enforcing"
	base.WAAP.BruteforceThreshold = 5
	base.WAAP.BruteforceWindowSeconds = 60
	base.Integrations.HA.Enabled = true
	base.Integrations.HA.PeerPort = 62026
	base.Integrations.HA.PeerIPs = []string{"10.20.30.7", "10.20.30.0/24", "fd00:20:30::7", "fd00:20:30::/64"}
	base.Integrations.HA.Token = "shared-cluster-token"

	if err := validateConfig(base); err != nil {
		t.Fatalf("valid HA IP/CIDR configuration was rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*ModularConfig)
	}{
		{
			name: "empty token",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.Token = ""
			},
		},
		{
			name: "surrounding token whitespace",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.Token = " shared-cluster-token "
			},
		},
		{
			name: "embedded token newline",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.Token = "shared\ncluster-token"
			},
		},
		{
			name: "missing peers",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.PeerIPs = nil
			},
		},
		{
			name: "invalid peer",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.PeerIPs = []string{"docker-network"}
			},
		},
		{
			name: "IPv4-mapped IPv6 peer",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.PeerIPs = []string{"::ffff:192.0.2.10"}
			},
		},
		{
			name: "CIDR with host bits",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.PeerIPs = []string{"10.20.30.3/24"}
			},
		},
		{
			name: "IPv6 CIDR with host bits",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.PeerIPs = []string{"fd00:20:30::1/64"}
			},
		},
		{
			name: "IPv4 default route",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.PeerIPs = []string{"0.0.0.0/0"}
			},
		},
		{
			name: "IPv4 scope broader than /24",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.PeerIPs = []string{"10.20.30.0/23"}
			},
		},
		{
			name: "IPv6 default route",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.PeerIPs = []string{"::/0"}
			},
		},
		{
			name: "IPv6 scope broader than /64",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.PeerIPs = []string{"fd00:20:30::/63"}
			},
		},
		{
			name: "IPv4-mapped IPv6 prefix",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.PeerIPs = []string{"::ffff:192.0.2.0/120"}
			},
		},
		{
			name: "zoned IPv6 peer",
			mutate: func(config *ModularConfig) {
				config.Integrations.HA.PeerIPs = []string{"fe80::1%eth0"}
			},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			candidate := *base
			candidate.Integrations.HA.PeerIPs = append([]string(nil), base.Integrations.HA.PeerIPs...)
			test.mutate(&candidate)
			if err := validateConfig(&candidate); err == nil {
				t.Fatal("invalid HA configuration was accepted")
			}
		})
	}
}

func TestLegacyValidationUsesBoundedHAPeersAndPinnedCustomFeeds(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	valid := NewFailSafeConfig()
	valid.HAEnabled = true
	valid.HAToken = "shared-cluster-token"
	valid.HAPeerIP = "10.20.30.7 10.20.30.0/24 fd00:20:30::7 fd00:20:30::/64"
	valid.ListChoice = ThreatListCustom
	valid.CustomURL = "https://feeds.example.invalid/deny-v4.txt"
	valid.CustomHash = digest
	if err := validateLegacyConfig(valid); err != nil {
		t.Fatalf("valid legacy HA and custom feed configuration was rejected: %v", err)
	}

	for _, peer := range []string{"0.0.0.0/0", "10.20.30.0/23", "::/0", "fd00:20:30::/63"} {
		candidate := *valid
		candidate.HAPeerIP = peer
		if err := validateLegacyConfig(&candidate); err == nil {
			t.Fatalf("legacy validation accepted broad HA peer %q", peer)
		}
	}

	for _, mutate := range []func(*Config){
		func(config *Config) { config.CustomHash = "" },
		func(config *Config) {
			config.CustomURL = ""
			config.CustomHash = digest
		},
		func(config *Config) {
			config.CustomURL = ""
			config.CustomHash = ""
		},
	} {
		candidate := *valid
		mutate(&candidate)
		if err := validateLegacyConfig(&candidate); err == nil {
			t.Fatal("legacy validation accepted an incomplete custom feed configuration")
		}
	}
}

func TestBunkerWebFeatureGateRequiresAuthenticatedHA_SW_CFG_002(t *testing.T) {
	base := &ModularConfig{}
	base.Core.ConfigDir = "/etc/syswarden/config/modules"
	base.Core.LogLevel = "INFO"
	base.Core.FirewallBackend = "keep"
	base.Core.SSHPort = "2222"
	base.Network.Wireguard.Port = "51820"
	base.Network.Wireguard.Subnet = "10.10.0.0/24"
	base.Security.Compliance.CheckInterval = "24h"
	base.WAAP.EnforcementMode = "enforcing"
	base.WAAP.BruteforceThreshold = 5
	base.WAAP.BruteforceWindowSeconds = 60
	base.Integrations.HA.PeerPort = 62026

	if err := validateConfig(base); err != nil {
		t.Fatalf("disabled BunkerWeb gate changed the default contract: %v", err)
	}

	base.Integrations.BunkerWeb.Enabled = true
	if err := validateConfig(base); err == nil {
		t.Fatal("BunkerWeb gate accepted disabled HA")
	}

	base.Integrations.HA.Enabled = true
	base.Integrations.HA.Token = " shared-token "
	base.Integrations.HA.PeerIPs = []string{"192.0.2.20"}
	if err := validateConfig(base); err == nil {
		t.Fatal("BunkerWeb gate accepted an HA token with surrounding whitespace")
	}

	base.Integrations.HA.Token = "shared-token"
	base.Integrations.HA.PeerIPs = nil
	if err := validateConfig(base); err == nil {
		t.Fatal("BunkerWeb gate accepted an empty HA peer allowlist")
	}

	base.Integrations.HA.PeerIPs = []string{"192.0.2.20", "10.20.30.0/24"}
	if err := validateConfig(base); err != nil {
		t.Fatalf("BunkerWeb gate rejected authenticated HA with canonical peers: %v", err)
	}
}

func TestHAV2ValidatorRejectsDuplicatePinsAndLocalPeer(t *testing.T) {
	base := &ModularConfig{}
	base.Core.ConfigDir = "/etc/syswarden/config/modules"
	base.Core.LogLevel = "INFO"
	base.Core.FirewallBackend = "keep"
	base.Core.SSHPort = "2222"
	base.Network.Wireguard.Port = "51820"
	base.Network.Wireguard.Subnet = "10.10.0.0/24"
	base.Security.Compliance.CheckInterval = "24h"
	base.WAAP.EnforcementMode = "enforcing"
	base.WAAP.BruteforceThreshold = 5
	base.WAAP.BruteforceWindowSeconds = 60
	base.Integrations.HA = HAConfig{ // #nosec G101 -- this test-only token is a non-secret fixture used to validate HA configuration
		Enabled: true, PeerIPs: []string{"192.0.2.20"}, PeerPort: 62026, Token: "shared-token",
		V2Enabled: true, ClusterID: "cluster-a", Epoch: 1, NodeID: "node-a", PeerID: "node-b", Role: "writer",
		V2SecretFile: "/etc/syswarden/ha/v2.secret", TLSCertFile: "/etc/syswarden/ha/node-a.crt",
		TLSKeyFile: "/etc/syswarden/ha/node-a.key", TLSCAFile: "/etc/syswarden/ha/ca.crt", PeerTLSName: "node-b",
		PeerCertSHA256: []string{strings.Repeat("a", 64)}, StateFile: "/var/lib/syswarden/ha/replication-v2.json",
		TransactionFile: "/var/lib/syswarden/ha/replication-v2.wal.json", HeartbeatIntervalSeconds: 2,
		HeartbeatTimeoutSeconds: 10, RequestTimeoutSeconds: 5,
	}
	if err := validateConfig(base); err != nil {
		t.Fatalf("valid HA v2 configuration rejected: %v", err)
	}
	bunkerWeb := *base
	bunkerWeb.Integrations = base.Integrations
	bunkerWeb.Integrations.BunkerWeb.Enabled = true
	if err := validateConfig(&bunkerWeb); err == nil {
		t.Fatal("HA v2 BunkerWeb integration reused the static peer identity as scheduler authorization")
	}
	bunkerWeb.Integrations.BunkerWeb.SchedulerIPs = []string{"192.0.2.40", "2001:db8:40::/64"}
	if err := validateConfig(&bunkerWeb); err != nil {
		t.Fatalf("valid BunkerWeb scheduler allowlist rejected: %v", err)
	}
	bunkerWeb.Integrations.BunkerWeb.SchedulerIPs = []string{"192.0.0.0/16"}
	if err := validateConfig(&bunkerWeb); err == nil {
		t.Fatal("overbroad BunkerWeb scheduler allowlist accepted")
	}
	bunkerWeb.Integrations.BunkerWeb.SchedulerIPs = []string{"2001:0db8:40::1"}
	if err := validateConfig(&bunkerWeb); err == nil {
		t.Fatal("non-canonical BunkerWeb scheduler address accepted")
	}
	duplicate := *base
	duplicate.Integrations.HA = base.Integrations.HA
	duplicate.Integrations.HA.PeerCertSHA256 = []string{strings.Repeat("a", 64), strings.Repeat("a", 64)}
	if err := validateConfig(&duplicate); err == nil {
		t.Fatal("duplicate HA v2 certificate pins accepted")
	}
	loopback := *base
	loopback.Integrations.HA = base.Integrations.HA
	loopback.Integrations.HA.PeerIPs = []string{"127.0.0.1"}
	if err := validateConfig(&loopback); err == nil {
		t.Fatal("loopback HA v2 peer accepted")
	}
	anchorCollision := *base
	anchorCollision.Integrations.HA = base.Integrations.HA
	anchorCollision.Integrations.HA.TransactionFile = anchorCollision.Integrations.HA.StateFile + ".anchor.json"
	if err := validateConfig(&anchorCollision); err == nil {
		t.Fatal("HA v2 transaction path colliding with the durable state anchor was accepted")
	}
	headCollision := *base
	headCollision.Integrations.HA = base.Integrations.HA
	headCollision.Integrations.HA.TransactionFile = headCollision.Integrations.HA.StateFile + ".head.wal.json"
	if err := validateConfig(&headCollision); err == nil {
		t.Fatal("HA v2 transaction path colliding with the durable head journal was accepted")
	}
	lockCollision := *base
	lockCollision.Integrations.HA = base.Integrations.HA
	lockCollision.Integrations.HA.TransactionFile = lockCollision.Integrations.HA.StateFile + ".instance.lock"
	if err := validateConfig(&lockCollision); err == nil {
		t.Fatal("HA v2 transaction path colliding with the instance lock was accepted")
	}
}

func TestMapToGlobalConfigCompatibility(t *testing.T) {
	previous := GlobalConfig
	t.Cleanup(func() { GlobalConfig = previous })

	modular := &ModularConfig{}
	modular.Core.EnterpriseMode = true
	modular.Core.SSHPort = "2222"
	modular.Network.WhitelistIPs = []string{"192.0.2.10", "2001:db8::10"}
	modular.Network.LanSubnets = []string{"10.0.0.0/8"}
	modular.Network.Wireguard.Port = "51820"
	modular.WAAP.BruteforceThreshold = 7
	modular.WAAP.BruteforceWindowSeconds = 90
	modular.Integrations.HA.PeerIPs = []string{"192.0.2.20", "192.0.2.21"}
	modular.Integrations.HA.PeerPort = 62026
	modular.Integrations.BunkerWeb.Enabled = true

	mapToGlobalConfig(modular)
	if GlobalConfig == nil {
		t.Fatal("mapToGlobalConfig() left GlobalConfig nil")
	}
	if GlobalConfig.SSHPort != "2222" || GlobalConfig.WGPort != "51820" {
		t.Fatalf("port mapping changed: SSH=%q WG=%q", GlobalConfig.SSHPort, GlobalConfig.WGPort)
	}
	if GlobalConfig.WhitelistIPs != "192.0.2.10 2001:db8::10" {
		t.Fatalf("whitelist mapping = %q", GlobalConfig.WhitelistIPs)
	}
	if GlobalConfig.BruteforceThreshold != "7" || GlobalConfig.BruteforceWindow != "90s" {
		t.Fatalf("WAAP mapping changed: threshold=%q window=%q", GlobalConfig.BruteforceThreshold, GlobalConfig.BruteforceWindow)
	}
	if GlobalConfig.HAPeerIP != "192.0.2.20 192.0.2.21" || GlobalConfig.HAPeerPort != "62026" {
		t.Fatalf("HA mapping changed: peers=%q port=%q", GlobalConfig.HAPeerIP, GlobalConfig.HAPeerPort)
	}
	if !GlobalConfig.BunkerWebEnabled {
		t.Fatal("BunkerWeb feature gate was not mapped to the runtime configuration")
	}
}
