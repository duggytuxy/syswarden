package config

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestCloudflareRequiresOneExplicitScopeAndNoEnvironment(t *testing.T) {
	t.Cleanup(viper.Reset)
	const section = "[integrations.cloudflare]\n"
	const selection = section + "enabled=true\nmode='observe'\nzone='example.org'\nhostname='shop.example.org'\n"
	load := func(base, overlay string) error {
		modules := map[string]string{}
		if base != "" {
			modules["40-integrations.toml"] = base
		}
		if overlay != "" {
			modules["99-user.toml"] = overlay
		}
		root := writeConfigFixture(t, validMaster("schema_version = 1"), modules)
		report, err := LoadConfigDirectory(root)
		if err == nil && len(report.UnknownKeys) != 0 {
			t.Fatal("unknown integration keys")
		}
		return err
	}
	const enabled = "integrations.cloudflare.enabled"
	if e := load("", ""); e != nil || viper.GetBool(enabled) {
		t.Fatal("historical install enabled", e)
	}
	if e := load(selection, ""); e != nil || !viper.GetBool(enabled) || viper.GetString("integrations.cloudflare.hostname") != "shop.example.org" {
		t.Fatal("scope missing", e)
	}
	for _, bad := range []string{
		section + "enabled=true", section + "enabled='true'", section + "enabled=true\nmode='observe'", section + "hostname='other.example.org'",
		section + "enabled=false\nmode='enforce'", section + "enabled=false\nmode=1", section + "enabled=false\ntoken='private-marker'",
		"integrations.cloudflare=false", "'integrations.cloudflare.enabled'=true", "[integrations]\n'cloudflare.mode'='enforce'",
		strings.Replace(selection, "observe", "enforce", 1), strings.Replace(selection, "observe", "unknown", 1),
		strings.Replace(selection, "enabled", "Enabled", 1), strings.Replace(selection, "cloudflare", "Cloudflare", 1),
		strings.Replace(selection, "shop.", "*.", 1), strings.Replace(selection, "shop.", "bad", 1),
		strings.Replace(selection, "shop.", "Shop.", 1), strings.Replace(selection, "shop.", "bad..", 1),
		strings.Replace(selection, "shop.example.org", "192.0.2.1", 1), strings.Replace(selection, "shop.example.org", "shop.example.org.extra", 1),
	} {
		if e := load(selection, bad); e == nil || strings.Contains(e.Error(), "private-marker") {
			t.Fatal("ambiguous or disclosing override", bad)
		}
	}
	if e := load(selection, section+"enabled=false"); e != nil || viper.GetBool(enabled) {
		t.Fatal("withdrawal failed", e)
	}
	t.Setenv("SYSWARDEN_INTEGRATIONS_CLOUDFLARE_HOSTNAME", "other.example.org")
	if load(selection, "") == nil {
		t.Fatal("environment selection accepted")
	}
}
