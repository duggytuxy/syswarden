package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestSidecarRuntimePolicyAndFailedMerge(t *testing.T) {
	t.Cleanup(viper.Reset)
	const table = "[network.blocklists]\n"
	const prefix = "network.blocklists."
	digest := strings.Repeat("b", 64)
	base := table + "selector_version=2\nlist_choice='2'\ncustom_url_ipv6='https://feed.invalid/list6'\ncustom_hash_ipv6='" + digest + "'\n"
	root := writeConfigFixture(t, validMaster("schema_version = 2"), map[string]string{"10-network.toml": base})
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "modules", "99-user.toml"), []byte(table+body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	v4 := "custom_url='https://feed.invalid/list4'\ncustom_sha256_sidecar='auto'\n"
	write(v4)
	diagnostics, err := LoadConfigDirectory(root)
	if err != nil || len(diagnostics.UnknownKeys) != 0 {
		t.Fatal("invalid mixed policy", err)
	}
	if viper.GetString(prefix+"custom_sha256_sidecar") != "auto" || viper.GetString(prefix+"custom_hash_ipv6") != digest || viper.GetString(prefix+"custom_sha256_sidecar_ipv6") != "" {
		t.Fatal("mixed verification settings lost")
	}
	for _, key := range []string{"CUSTOM_SHA256_SIDECAR", "CUSTOM_SHA256_SIDECAR_IPV6"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv("SYSWARDEN_NETWORK_BLOCKLISTS_"+key, "PRIVATE")
			if viper.GetString(prefix+strings.ToLower(key)) == "PRIVATE" {
				t.Fatal("environment changed the published sidecar")
			}
			if _, err := LoadConfigDirectory(root); err == nil {
				t.Fatal("accepted sidecar environment override")
			}
		})
	}
	for _, invalid := range []string{
		"custom_sha256_sidecar_ipv6='auto'\n",
		"custom_sha256_sidecar='auto'\n",
		"custom_sha256_sidecar=true\n",
		"Custom_SHA256_Sidecar=''\n",
		"custom_url='https://feed.invalid/list?version=PRIVATE'\ncustom_sha256_sidecar='auto'\n",
		"custom_url='https://feed.invalid/list'\ncustom_sha256_sidecar='http://feed.invalid/PRIVATE'\n",
		"custom_url='https://feed.invalid/list'\ncustom_sha256_sidecar='https://PRIVATE@feed.invalid/check'\n",
		"custom_url_ipv6='https://feed.invalid/list6#PRIVATE'\n",
		"custom_hash_ipv6=''\ncustom_sha256_sidecar_ipv6='https://feed.invalid/check#PRIVATE'\n",
		"custom_hash_ipv6=''\ncustom_sha256_sidecar_ipv6='https://raw.githubusercontent.com/duggytuxy/Data-Shield_IPv4_Blocklist/main/prod_critical_data-shield_ipv4_blocklist.txt'\n",
	} {
		write(invalid)
		if _, err := LoadConfigDirectory(root); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("unsafe sidecar accepted or disclosed: %v", err)
		}
		if viper.GetString(prefix+"custom_sha256_sidecar") != "auto" || viper.GetString(prefix+"custom_hash_ipv6") != digest {
			t.Fatal("failed merge changed published verification settings")
		}
	}
	const explicit = "https://check.invalid/list6.sha256?version=2"
	write("custom_hash_ipv6=''\ncustom_sha256_sidecar_ipv6='" + explicit + "'\n")
	if _, err := LoadConfigDirectory(root); err != nil {
		t.Fatal(err)
	}
	if viper.GetString(prefix+"custom_hash_ipv6") != "" || viper.GetString(prefix+"custom_sha256_sidecar_ipv6") != explicit || viper.GetString(prefix+"custom_sha256_sidecar") != "" {
		t.Fatal("explicit IPv6 sidecar or IPv4 removal lost")
	}
}
