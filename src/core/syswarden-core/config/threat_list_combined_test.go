package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestCombinedFeedsRuntimeSelectionAndReconfiguration(t *testing.T) {
	t.Cleanup(viper.Reset)
	const table = "[network.blocklists]\n"
	const key = "network.blocklists.include_standard"
	const current = "selector_version=2\nlist_choice='2'\ninclude_standard=true\n"
	const sidecar = "custom_url_ipv6='https://feed.invalid/list6'\ncustom_sha256_sidecar_ipv6='auto'\n"
	root := writeConfigFixture(t, validMaster("schema_version = 2"), map[string]string{"10-network.toml": table + current, "99-user.toml": table + sidecar})
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "modules", "99-user.toml"), []byte(table+content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	diagnostics, err := LoadConfigDirectory(root)
	if err != nil || len(diagnostics.UnknownKeys) != 0 || !viper.GetBool(key) || viper.GetString("network.blocklists.list_choice") != ThreatListCustom {
		t.Fatal("verified combined feed policy lost", err)
	}
	for _, invalid := range []string{
		"", "include_standard=true\n" + sidecar, "include_standard=1\n" + sidecar, "include_standard='false'\n" + sidecar,
		"INCLUDE_STANDARD=false\n" + sidecar, "selector_version=1\nlist_choice='3'\ninclude_standard=true\n" + sidecar,
		"selector_version=2\nlist_choice='3'\ninclude_standard=true\n" + sidecar,
		"selector_version=2\nlist_choice='1'\n" + sidecar, "selector_version=2\nlist_choice='2'\n" + sidecar,
		"selector_version=1\nlist_choice='3'\n" + sidecar, "custom_url='https://feed.invalid/v4'\n" + sidecar,
		"custom_url_ipv6='https://feed.invalid/v6'\ncustom_hash_ipv6='invalid'\n",
	} {
		write(invalid)
		if _, err := LoadConfigDirectory(root); err == nil || !viper.GetBool(key) || viper.GetString("network.blocklists.custom_sha256_sidecar_ipv6") != "auto" {
			t.Fatalf("invalid override accepted or previous selection lost: %q", invalid)
		}
	}
	pin := "custom_url='https://feed.invalid/v4'\ncustom_hash='" + strings.Repeat("a", 64) + "'\n"
	write(pin)
	if _, err := LoadConfigDirectory(root); err != nil || !viper.GetBool(key) {
		t.Fatal("valid changed source rejected", err)
	}
	write("include_standard=false\n" + pin)
	if _, err := LoadConfigDirectory(root); err != nil || viper.GetBool(key) || viper.GetString("network.blocklists.list_choice") != ThreatListCustom {
		t.Fatal("explicit custom-only override lost", err)
	}
	t.Setenv("SYSWARDEN_NETWORK_BLOCKLISTS_INCLUDE_STANDARD", "true")
	if viper.GetBool(key) {
		t.Fatal("environment changed a published policy")
	}
	if _, err := LoadConfigDirectory(root); err == nil || viper.GetBool(key) {
		t.Fatal("environment authorized Standard")
	}
}
