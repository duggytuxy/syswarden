package config

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestBarracudaOnlyExplicitObservation(t *testing.T) {
	t.Cleanup(viper.Reset)
	const section = "[integrations.barracuda]\n"
	const approved = section + "enabled = true\nmode = 'observe'\nmax_ttl_seconds = 1800\n"
	const enabled = "integrations.barracuda.enabled"
	const ttl = "integrations.barracuda.max_ttl_seconds"
	load := func(modules map[string]string) error {
		root := writeConfigFixture(t, validMaster("schema_version = 1"), modules)
		diagnostics, err := LoadConfigDirectory(root)
		if len(diagnostics.UnknownKeys) != 0 {
			t.Fatal("unexpected unknown settings")
		}
		return err
	}
	if err := load(nil); err != nil || viper.GetBool(enabled) || viper.GetInt(ttl) != barracudaMaxTTL {
		t.Fatalf("historical settings changed: %v", err)
	}
	const file = "40-integrations.toml"
	if err := load(map[string]string{file: approved}); err != nil || !viper.GetBool(enabled) || viper.GetInt(ttl) != 1800 {
		t.Fatalf("observation selection lost: %v", err)
	}
	for _, override := range []string{"mode='enforce'", "mode='Observe'", "enabled=true", "enabled='true'", "max_ttl_seconds=0", "max_ttl_seconds=2592001", "max_ttl_seconds=1.5", "token='private-marker'"} {
		err := load(map[string]string{file: approved, "99-user.toml": section + override})
		if err == nil || strings.Contains(err.Error(), "private-marker") {
			t.Fatal("invalid setting accepted or disclosed")
		}
	}
	if err := load(map[string]string{file: approved, "99-user.toml": section + "enabled=false"}); err != nil || viper.GetBool(enabled) {
		t.Fatalf("withdrawal failed: %v", err)
	}
	t.Setenv("SYSWARDEN_INTEGRATIONS_BARRACUDA_ENABLED", "true")
	if viper.GetBool(enabled) || load(nil) == nil {
		t.Fatal("environment override accepted")
	}
}
