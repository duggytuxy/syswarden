package config

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const wazuhModule = "[integrations.wazuh]\n"
const wazuhIntegration = wazuhModule + "enabled=true\nip='192.0.2.20'\ncomm_port='1514'\nenroll_port='1515'\nname='PRIVATE-NAME'\ngroup='PRIVATE-GROUP'\n"
const wazuhPackage = "install_agent=true\nagent_version='5.0.0'\n"

func TestWazuhAgentPackageReviewBeforePublication(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	if err := writeModuleFixture(user, []byte(wazuhIntegration), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ParseConfigForInspection(root); err != nil {
		t.Fatal(err)
	}
	active := GlobalConfig
	before := directoryDigest(t, root)
	edit, err := BeginUserModuleEdit(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := edit.Prepare(t.Context(), []byte(wazuhIntegration+wazuhPackage))
	if err != nil {
		t.Fatal(err)
	}
	current, err := PreviewConfiguration(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	proposed := effectText(proposal.Review().Effects)
	for _, required := range []string{"wazuh-agent 5.0.0-1", "Wazuh 5.x production channel", "DEB amd64 or RPM x86_64", "service files, accounts and system policy", "downloads nothing"} {
		if !strings.Contains(proposed, required) || strings.Contains(effectText(current.Effects), required) {
			t.Fatal("package effects must appear only in the proposed installation", required)
		}
	}
	if strings.Contains(proposed, "PRIVATE") || strings.Contains(proposed, "192.0.2.20") ||
		active != GlobalConfig || active.WazuhInstallAgent || !reflect.DeepEqual(before, directoryDigest(t, root)) {
		t.Fatal("package review disclosed or published private configuration")
	}
	if err := writeModuleFixture(user, []byte(wazuhIntegration+wazuhPackage), 0600); err != nil {
		t.Fatal(err)
	}
	published, err := PreviewConfiguration(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := CaptureActivationPolicy(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if proposed != effectText(published.Effects) || proposed != effectText(policy.Review().Effects) || active != GlobalConfig {
		t.Fatal("preview and activation disagree with the reviewed installation effects")
	}
}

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

func TestWazuhAgentSelectionAndReview(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	if err := ParseConfigForInspection(root); err != nil || GlobalConfig.EnableWazuh || GlobalConfig.WazuhInstallAgent || GlobalConfig.WazuhAgentVersion != "" {
		t.Fatal("fresh installation selected Wazuh", err)
	}
	for _, tc := range []struct {
		name, selection, version string
	}{
		{"independent", "", ""},
		{"explicit package", wazuhPackage, "5.0.0"},
		{"package withdrawn", "install_agent=false\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			install := tc.version != ""
			if err := writeModuleFixture(user, []byte(wazuhIntegration+tc.selection+"other_key='PRIVATE-VALUE'\n"), 0600); err != nil {
				t.Fatal(err)
			}
			report, err := ValidateModularConfig(root)
			if err != nil || strings.Join(report.UnknownKeys, ",") != "integrations.wazuh.other_key" {
				t.Fatal("Wazuh schema classification changed", report.UnknownKeys, err)
			}
			if err := ParseConfigForInspection(root); err != nil {
				t.Fatal(err)
			}
			preview, err := PreviewConfiguration(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := CaptureActivationPolicy(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			effective, err := policy.Configuration(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range []*Config{GlobalConfig, effective} {
				if !c.EnableWazuh || c.WazuhInstallAgent != install || c.WazuhAgentVersion != tc.version {
					t.Fatal("load and activation must preserve the explicit Wazuh choices")
				}
			}
			if install {
				for key, want := range map[string]string{wazuhInstallKey: "true", wazuhVersionKey: "5.0.0"} {
					if got, set, err := GetValidatedModularValue(root, key); err != nil || !set || got != want {
						t.Fatal("validated Wazuh setting lost", key, err)
					}
				}
			}
			review := policy.Review()
			for _, effects := range [][]ConfigurationEffect{preview.Effects, review.Effects} {
				detail := effectText(effects)
				if strings.Contains(detail, "independently installed Wazuh") == install || strings.Contains(detail, "wazuh-agent 5.0.0") != install || strings.Contains(detail, "PRIVATE") || strings.Contains(detail, "192.0.2.20") {
					t.Fatal("misleading or unredacted Wazuh review")
				}
				for _, required := range []string{"syswarden config install-wazuh-agent", "verified local package", "does not enroll the agent or change log inputs", "Clear install_agent and agent_version"} {
					if strings.Contains(detail, required) != install {
						t.Fatal("incorrect Wazuh operation in preview", required)
					}
				}
			}
			for _, plan := range [][]string{report.ModulePlan, preview.ModulePlan, review.ModulePlan} {
				text := strings.Join(plan, "\n")
				if strings.Contains(text, "wazuh-agent 5.0.0") != install || strings.Contains(text, "PRIVATE") || strings.Contains(text, "192.0.2.20") {
					t.Fatal("misleading or unredacted Wazuh plan")
				}
			}
		})
	}
}

func TestWazuhAgentInvalidRequestsNeverPublish(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	if err := ParseConfig(root); err != nil {
		t.Fatal(err)
	}
	accepted := GlobalConfig
	for index, content := range invalidWazuhRequests() {
		if err := writeModuleFixture(user, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		_, checkErr := ValidateModularConfig(root)
		_, _, getErr := GetValidatedModularValue(root, wazuhInstallKey)
		_, previewErr := PreviewConfiguration(t.Context(), root)
		_, captureErr := CaptureActivationPolicy(t.Context(), root)
		for _, err := range []error{checkErr, getErr, previewErr, captureErr, ParseConfig(root)} {
			if err == nil || strings.Contains(err.Error(), "PRIVATE") || GlobalConfig != accepted {
				t.Fatalf("invalid Wazuh request %d accepted, published or exposed", index)
			}
		}
	}
}

func TestWazuhAgentRequiresTOMLAcrossProfiles(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root := t.TempDir()
	master := filepath.Join(root, "config.toml")
	for _, profile := range []string{"", "[core]\ninstall_profile='standard-v1'\n"} {
		if err := writeModuleFixture(master, []byte(profile+wazuhIntegration), 0600); err != nil {
			t.Fatal(err)
		}
		if err := ParseConfigForInspection(root); err != nil || !GlobalConfig.EnableWazuh || GlobalConfig.WazuhInstallAgent || GlobalConfig.WazuhAgentVersion != "" {
			t.Fatal("existing Wazuh integration inferred package consent", err)
		}
		for _, key := range []string{"SYSWARDEN_INTEGRATIONS_WAZUH_INSTALL_AGENT", "SYSWARDEN_INTEGRATIONS_WAZUH_AGENT_VERSION", "SYSWARDEN_INTEGRATIONS_WAZUH_ENABLED"} {
			t.Run(key, func(t *testing.T) {
				if err := writeModuleFixture(master, []byte(profile+wazuhIntegration+wazuhPackage), 0600); err != nil {
					t.Fatal(err)
				}
				t.Setenv(key, "true")
				if err := ParseConfigForInspection(root); err == nil || GlobalConfig.WazuhInstallAgent {
					t.Fatal("accepted a Wazuh package selection with environment overrides")
				}
			})
		}
	}
}

func TestWazuhAgentActivationEncoding(t *testing.T) {
	wazuh := WazuhConfig{Enabled: true}
	encoded, err := json.Marshal(wazuh)
	if err != nil || strings.Contains(string(encoded), "InstallAgent") || strings.Contains(string(encoded), "AgentVersion") {
		t.Fatal("unselected Wazuh package changed activation encoding", err)
	}
	wazuh.InstallAgent, wazuh.AgentVersion = true, "5.0.0"
	encoded, err = json.Marshal(wazuh)
	if err != nil || !strings.Contains(string(encoded), `"InstallAgent":true`) || !strings.Contains(string(encoded), `"AgentVersion":"5.0.0"`) {
		t.Fatal("Wazuh package selection missing from activation encoding", err)
	}
}
