package config

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

const wazuhModule = "[integrations.wazuh]\n"
const wazuhIntegration = wazuhModule + "enabled=true\nip='192.0.2.20'\ncomm_port='1514'\nenroll_port='1515'\nname='PRIVATE-NAME'\ngroup='PRIVATE-GROUP'\n"
const wazuhPackage = "install_agent=true\nagent_version='5.0.0'\n"

func invalidWazuhRequests() []string {
	return []string{
		wazuhModule + wazuhPackage,
		wazuhModule + "enabled=false\n" + wazuhPackage,
		wazuhModule + "enabled=true\n" + wazuhPackage,
		wazuhIntegration + "install_agent=true\n",
		wazuhIntegration + "install_agent='true'\nagent_version='5.0.0'\n",
		wazuhIntegration + "install_agent=1\nagent_version='5.0.0'\n",
		wazuhIntegration + "install_agent='false'\n",
		wazuhIntegration + "Install_Agent=true\nagent_version='5.0.0'\n",
		wazuhIntegration + "\"\\u0130nstall_agent\"=true\nagent_version='5.0.0'\n",
		wazuhIntegration + "install_agent=true\nAgent_Version='5.0.0'\n",
		wazuhIntegration + "agent_version='5.0.0'\n",
		wazuhIntegration + "install_agent=false\nagent_version='5.0.0'\n",
		wazuhIntegration + "install_agent=false\nagent_version=''\n",
		wazuhIntegration + "install_agent=true\nagent_version=5.0\n",
		wazuhIntegration + "install_agent=true\nagent_version=['5.0.0']\n",
		wazuhIntegration + "install_agent=true\nagent_version='5.0.0 '\n",
		wazuhIntegration + "install_agent=true\nagent_version='5.0.0-rc1'\n",
		wazuhIntegration + "install_agent=true\nagent_version='5.0.1'\n",
		wazuhIntegration + "install_agent=true\nagent_version='4.14.0'\n",
		wazuhIntegration + "install_agent=true\nagent_version='PRIVATE-VERSION'\n",
		"'integrations.wazuh.install_agent'=true\n" + wazuhIntegration + "agent_version='5.0.0'\n",
		"[integrations]\n'wazuh.agent_version'='5.0.0'\n" + wazuhIntegration + "install_agent=true\n",
	}
}

func TestWazuhAgentRuntimePolicy(t *testing.T) {
	t.Cleanup(viper.Reset)
	for _, tc := range []struct {
		selection, version string
	}{
		{"", ""},
		{wazuhPackage, "5.0.0"},
		{"install_agent=false\n", ""},
	} {
		root := writeConfigFixture(t, validMaster(""), map[string]string{
			"40-integrations.toml": wazuhIntegration,
			"99-user.toml":         wazuhModule + tc.selection + "other_key='PRIVATE-VALUE'\n",
		})
		candidate, diagnostics, err := loadCandidateWithEnvironment(root, readSecureRegularFile, false)
		if err != nil || strings.Join(diagnostics.UnknownKeys, ",") != "integrations.wazuh.other_key" {
			t.Fatal("unexpected Wazuh policy diagnostics", diagnostics.UnknownKeys, err)
		}
		if _, err := LoadConfigDirectory(root); err != nil {
			t.Fatal(err)
		}
		for _, loaded := range []*viper.Viper{candidate, viper.GetViper()} {
			if !loaded.GetBool("integrations.wazuh.enabled") || loaded.GetBool(wazuhInstallKey) != (tc.version != "") || loaded.GetString(wazuhVersionKey) != tc.version {
				t.Fatal("published Wazuh package settings differ from TOML")
			}
		}
	}
	for index, content := range invalidWazuhRequests() {
		root := writeConfigFixture(t, validMaster("schema_version = 2"), map[string]string{"99-user.toml": content})
		if _, err := LoadConfigDirectory(root); err == nil || strings.Contains(err.Error(), "PRIVATE") || viper.GetBool(wazuhInstallKey) || viper.GetString(wazuhVersionKey) != "" {
			t.Fatalf("invalid Wazuh request %d accepted, published or exposed", index)
		}
	}
}

func TestWazuhAgentEnvironmentCannotAuthorizeOrChangeSelection(t *testing.T) {
	t.Cleanup(viper.Reset)
	root := writeConfigFixture(t, validMaster(""), map[string]string{"40-integrations.toml": wazuhIntegration})
	if _, err := LoadConfigDirectory(root); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"SYSWARDEN_INTEGRATIONS_WAZUH_INSTALL_AGENT": "true",
		"SYSWARDEN_INTEGRATIONS_WAZUH_AGENT_VERSION": "5.0.0",
	} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, value)
			if _, err := LoadConfigDirectory(root); err == nil || viper.GetBool(wazuhInstallKey) || viper.GetString(wazuhVersionKey) != "" {
				t.Fatal("Wazuh package environment changed the published selection")
			}
		})
	}
	root = writeConfigFixture(t, validMaster(""), map[string]string{"40-integrations.toml": wazuhIntegration + wazuhPackage})
	if _, err := LoadConfigDirectory(root); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYSWARDEN_INTEGRATIONS_WAZUH_ENABLED", "false")
	if _, err := LoadConfigDirectory(root); err == nil || !viper.GetBool("integrations.wazuh.enabled") || !viper.GetBool(wazuhInstallKey) {
		t.Fatal("environment changed the published Wazuh request")
	}
}
