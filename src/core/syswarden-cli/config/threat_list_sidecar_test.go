package config

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestSidecarMergedVerificationAndRedaction(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	const table = "[network.blocklists]\n"
	const sidecar = "https://private-check.invalid/list.sha256?version=PRIVATE"
	digest := strings.Repeat("a", 64)
	base := table + "selector_version=2\nlist_choice='2'\ncustom_url='https://private-feed.invalid/v4'\ncustom_hash='" + digest + "'\n"
	if err := writeModuleFixture(user, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	override := filepath.Join(root, "modules", "zz-source.toml")
	write := func(content string) {
		t.Helper()
		if err := writeModuleFixture(override, []byte(table+content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	v6 := "custom_url_ipv6='https://private-feed.invalid/v6?version=1'\ncustom_sha256_sidecar_ipv6='" + sidecar + "'\n"
	write(v6)
	if err := ParseConfig(root); err != nil {
		t.Fatal(err)
	}
	if GlobalConfig.CustomHash != digest || GlobalConfig.CustomSHA256Sidecar != "" || GlobalConfig.CustomHashIPv6 != "" || GlobalConfig.CustomSHA256SidecarIPv6 != sidecar {
		t.Fatal("mixed IPv4 pin and IPv6 sidecar did not survive the effective merge")
	}
	previous := GlobalConfig
	for _, invalid := range []string{
		"custom_sha256_sidecar='auto'\n",
		"custom_hash=''\ncustom_sha256_sidecar='AUTO'\n",
		"custom_hash=''\ncustom_sha256_sidecar='https://private-check.invalid/PRIVATE#'\n",
		"custom_hash=''\ncustom_url='https://private-feed.invalid/feed?value=PRIVATE'\ncustom_sha256_sidecar='auto'\n",
		"custom_url='https://private-feed.invalid/v4#PRIVATE'\n",
		"custom_sha256_sidecar_ipv6='auto'\n",
		"custom_sha256_sidecar_ipv6=true\n",
		"CUSTOM_SHA256_SIDECAR_IPV6=''\n",
		v6 + "custom_hash_ipv6='" + digest + "'\n",
	} {
		write(invalid)
		_, checkErr := ValidateModularConfig(root)
		_, previewErr := PreviewConfiguration(t.Context(), root)
		_, activationErr := CaptureActivationPolicy(t.Context(), root)
		for _, err := range []error{checkErr, previewErr, activationErr, ParseConfig(root)} {
			if err == nil || strings.Contains(err.Error(), "PRIVATE") || strings.Contains(err.Error(), ".invalid") {
				t.Fatalf("invalid sidecar accepted or disclosed: %v", err)
			}
		}
		if previous != GlobalConfig {
			t.Fatal("invalid override displaced the last valid configuration")
		}
	}
	// The administrator must explicitly clear an inherited pin.
	write(v6 + "custom_hash=''\ncustom_sha256_sidecar='auto'\n")
	if err := ParseConfig(root); err != nil {
		t.Fatal(err)
	}
	if GlobalConfig.CustomSHA256Sidecar != "auto" || GlobalConfig.CustomHash != "" {
		t.Fatal("explicit pin removal was lost")
	}
	if got, ok, err := GetValidatedModularValue(root, "network.blocklists.custom_sha256_sidecar"); err != nil || !ok || got != "auto" {
		t.Fatal("validated sidecar selection was lost", err)
	}
	preview, err := PreviewConfiguration(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := CaptureActivationPolicy(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	review := policy.Review()
	if preview.UnknownKeyCount != 0 || review.UnknownKeyCount != 0 {
		t.Fatal("sidecar keys were not recognized")
	}
	for _, effects := range [][]ConfigurationEffect{preview.Effects, review.Effects} {
		description := effectText(effects)
		if !strings.Contains(description, "IPv4 uses an automatic") || !strings.Contains(description, "IPv6 uses an explicit") {
			t.Fatal("missing verification modes")
		}
	}
	wire, err := json.Marshal([]any{preview, review})
	if err != nil || strings.Contains(string(wire), ".invalid") || strings.Contains(string(wire), "PRIVATE") {
		t.Fatal("review disclosed private source or checksum data")
	}
	effective, err := policy.Configuration(t.Context())
	if err != nil || effective.CustomSHA256Sidecar != "auto" || effective.CustomSHA256SidecarIPv6 != sidecar || effective.CustomHash != "" {
		t.Fatal("activation lost the validated sidecar policy", err)
	}
	for _, key := range []string{"CUSTOM_SHA256_SIDECAR", "CUSTOM_SHA256_SIDECAR_IPV6"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv("SYSWARDEN_NETWORK_BLOCKLISTS_"+key, "")
			if err := ParseConfig(root); err == nil {
				t.Fatal("accepted a sidecar environment override")
			}
		})
	}
}

func TestSidecarHistoricalNativeAdmission(t *testing.T) {
	root, user := initializedUserModule(t)
	data := "[network.blocklists]\nselector_version=1\nlist_choice='3'\ncustom_url='https://feed.invalid/v4'\ncustom_sha256_sidecar='auto'\n"
	if err := writeModuleFixture(user, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateModularConfig(root); err != nil {
		t.Fatal(err)
	}
	if err := CheckHistoricalNativeThreatList(t.Context(), root, filepath.Join(root, "legacy.conf")); err == nil || !strings.Contains(err.Error(), "cannot verify SHA-256 sidecars") {
		t.Fatal("historical runtime was allowed to ignore a sidecar", err)
	}
}

func TestSidecarActivationEncodingPreservesExistingPolicies(t *testing.T) {
	policy := BlocklistsConfig{ListChoice: ThreatListCustom, CustomURL: "https://feed.invalid/list", CustomHash: strings.Repeat("b", 64)}
	before, err := json.Marshal(policy)
	if err != nil || strings.Contains(string(before), "Sidecar") {
		t.Fatal("absent sidecar changed the previous effective policy encoding", err)
	}
	policy.CustomHash = ""
	policy.CustomSHA256Sidecar = "auto"
	after, err := json.Marshal(policy)
	if err != nil || !strings.Contains(string(after), "\"CustomSHA256Sidecar\":\"auto\"") {
		t.Fatal("selected sidecar is missing from the activation binding", err)
	}
}
