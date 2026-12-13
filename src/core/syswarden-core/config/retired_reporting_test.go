package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestRetiredReportingExcludedBeforeRuntimePublication(t *testing.T) {
	t.Cleanup(viper.Reset)
	marker := strings.Repeat("q", 80)
	historical := "[integrations.abuseipdb]\nenabled=true\napi_key='" + marker + "'\n"
	root := writeConfigFixture(t, validMaster("schema_version=1")+historical, map[string]string{
		"40-integrations.toml": historical + "[integrations.wazuh]\nname='retained'\n",
		"99-user.toml":         "[integrations.abuseipdb]\nenabled=false\n[core]\nlog_level='WARN'\n",
	})
	check := func(v *viper.Viper, diagnostics Diagnostics, level string) {
		t.Helper()
		if len(diagnostics.UnknownKeys) != 0 || len(diagnostics.DeprecatedKeys) != 0 {
			t.Fatal("discarded input escaped into configuration diagnostics")
		}
		settings, err := json.Marshal(v.AllSettings())
		if err != nil || strings.Contains(string(settings), marker) || strings.Contains(string(settings), "abuseipdb") ||
			v.IsSet("integrations.abuseipdb.enabled") || v.IsSet("integrations.abuseipdb.api_key") {
			t.Fatal("discarded reporting settings entered runtime configuration")
		}
		if v.GetString("core.log_level") != level || v.GetString("integrations.wazuh.name") != "retained" {
			t.Fatal("unrelated settings or their precedence changed")
		}
	}

	// The approved loader uses this path with environment access disabled.
	candidate, diagnostics, err := loadCandidateWithEnvironment(root, readSecureRegularFile, false)
	if err != nil {
		t.Fatal(err)
	}
	check(candidate, diagnostics, "WARN")
	// Inspection still binds supported environment keys explicitly.
	t.Setenv("SYSWARDEN_CORE_LOG_LEVEL", "DEBUG")
	t.Setenv("SYSWARDEN_INTEGRATIONS_ABUSEIPDB_ENABLED", "true")
	t.Setenv("SYSWARDEN_INTEGRATIONS_ABUSEIPDB_API_KEY", marker)
	for range 2 {
		diagnostics, err := LoadConfigDirectory(root)
		if err != nil {
			t.Fatal(err)
		}
		check(viper.GetViper(), diagnostics, "DEBUG")
	}
}

func TestRetiredReportingRejectsMalformedOrAmbiguousInput(t *testing.T) {
	t.Cleanup(viper.Reset)
	viper.Set("core.log_level", "WARN")
	for i, input := range []string{
		"[integrations.\"abuse\\u0130pdb\"]\napi_key='private'",
		"[\"\\u0130ntegrations\".abuseipdb]\napi_key='private'",
		"[integrations.abuseipdb]\napi_key='private'\napi_key='duplicate'",
		"SYSWARDEN_ABUSE_API_KEY='private'",
		"SYSWARDEN_ENABLE_ABUSE=true",
		"integrations_abuseipdb_api_key='private'",
		"SYSWARDEN_INTEGRATIONS_ABUSEIPDB_API_KEY='private'",
		"'SYSWARDEN.INTEGRATIONS-ABUSEIPDB.API-KEY'='private'",
		"sYsWaRdEn-enable-abuse=true",
		"[[integrations]]\nabuseipdb.api_key='private'",
		"[[integrations.abuseipdb]]\napi_key='private'",
		"'integrations.abuseipdb'.api_key='private'",
		"'integrations.abuseipdb.api_key'='private'",
		"[integrations]\n'abuseipdb.api_key'='private'",
		"[integrations]\nabuseipdb='private'",
		"[integrations.AbuseIPDB]\napi_key='private'",
		"[Integrations.abuseipdb]\napi_key='private'",
		"[integrations.abuseipdb]\nenabled='private'",
		"[integrations.abuseipdb]\napi_key=['private']",
		"[integrations.abuseipdb]\nprivate='private'",
		"[integrations.abuseipdb]\napi_key='private'\nAPI_KEY='private'",
	} {
		root := writeConfigFixture(t, validMaster("schema_version=1"), map[string]string{"40-integrations.toml": input})
		diagnostics, err := LoadConfigDirectory(root)
		if err == nil || strings.Contains(err.Error(), "private") ||
			len(diagnostics.UnknownKeys) != 0 || viper.GetString("core.log_level") != "WARN" {
			t.Fatalf("case %d was accepted, disclosed data or changed the prior runtime", i)
		}
	}
}
