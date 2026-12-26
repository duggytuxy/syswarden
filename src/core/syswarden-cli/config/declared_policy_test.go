package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeclaredPolicyRequiresTransportAndUnchangedSource(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	for _, file := range []string{"syswarden.toml", "modules/10-network.toml"} {
		document := map[string]any{"network": map[string]any{"policy_mode": DeclaredPolicyMode}}
		if validateOptionalModuleDocument(file, document) == nil {
			t.Fatal("accepted detached mode")
		}
	}
	if validateOptionalModuleDocument(operatorPolicyModulePath, map[string]any{"network.policy_mode": DeclaredPolicyMode}) == nil {
		t.Fatal("accepted alias")
	}
	declared := func(s string) string {
		return strings.Replace(s, `policy_mode = "host"`, `policy_mode = "declared"`, 1)
	}
	for _, module := range []string{"[network]\npolicy_mode = \"declared\"\n", declared(validOperatorPolicyModule)} {
		if err := loadModularConfig(operatorPolicyFixture(t, module)); err == nil || !strings.Contains(err.Error(), "explicit TCP or UDP") {
			t.Fatalf("missing transport: %v", err)
		}
	}
	module := declared(validTransportOperatorPolicyModule)
	root := operatorPolicyFixture(t, module)
	if err := loadModularConfig(root); err != nil {
		t.Fatal(err)
	}
	if GlobalConfig.FirewallPolicyMode != DeclaredPolicyMode || len(GlobalConfig.OperatorPolicy.Rules) != 2 {
		t.Fatal("declared transport rules lost")
	}
	if err := ReattestOperatorPolicySource(GlobalConfig); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, operatorPolicyModulePath), []byte(validTransportOperatorPolicyModule), 0600); err != nil {
		t.Fatal(err)
	}
	if ReattestOperatorPolicySource(GlobalConfig) == nil {
		t.Fatal("accepted changed mode on disk")
	}
}

func TestDeclaredPolicyPreviewAndExplicitReturnToHost(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root := operatorPolicyFixture(t, validTransportOperatorPolicyModule)
	for _, mode := range []string{"host", DeclaredPolicyMode, "host"} {
		module := strings.Replace(validTransportOperatorPolicyModule, `"host"`, `"`+mode+`"`, 1)
		if err := os.WriteFile(filepath.Join(root, operatorPolicyModulePath), []byte(module), 0600); err != nil {
			t.Fatal(err)
		}
		if err := loadModularConfig(root); err != nil {
			t.Fatal(err)
		}
		if GlobalConfig.FirewallPolicyMode != mode || len(GlobalConfig.OperatorPolicy.Rules) != 2 {
			t.Fatal("policy changed during transition")
		}
		var c ModularConfig
		c.Network.PolicyMode = mode
		first := configurationEffects(&c)[0]
		if first.Area != "Firewall" || strings.Contains(first.Detail, "skips listener discovery") != (mode == DeclaredPolicyMode) {
			t.Fatalf("wrong preview: %v", first)
		}
	}
}

func TestOperatorPolicyReattestationRejectsModeAndRuleLoss(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	for _, mode := range []string{"host", DeclaredPolicyMode} {
		t.Run(mode, func(t *testing.T) {
			module := strings.Replace(validTransportOperatorPolicyModule, `"host"`, `"`+mode+`"`, 1)
			root := operatorPolicyFixture(t, module)
			if err := loadModularConfig(root); err != nil {
				t.Fatal(err)
			}
			activation, err := CaptureActivationPolicy(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			captured, err := activation.Configuration(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			recovery, err := InspectOperatorPolicyForRecovery(root)
			if err != nil {
				t.Fatal(err)
			}
			for name, original := range map[string]*Config{"loaded": GlobalConfig, "captured": captured, "recovery": recovery} {
				t.Run(name, func(t *testing.T) {
					if err := ReattestOperatorPolicySource(original); err != nil {
						t.Fatal(err)
					}
					candidate := *original
					candidate.OperatorPolicy.Rules = nil
					if err := ReattestOperatorPolicySource(&candidate); err == nil {
						t.Fatal("erasure of all rules bypassed reattestation")
					}
					candidate = *original
					for _, other := range []string{"", "host", "lists", DeclaredPolicyMode} {
						if other == original.FirewallPolicyMode {
							continue
						}
						candidate.FirewallPolicyMode = other
						if err := ReattestOperatorPolicySource(&candidate); err == nil {
							t.Fatal("accepted a different mode under the same attestation")
						}
					}
					if err := ReattestOperatorPolicySource(original); err != nil {
						t.Fatal("refusal changed the reviewed policy", err)
					}
				})
			}
		})
	}
}

func TestOperatorPolicyRefusesLateConfigurationChanges(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	dir := operatorPolicyFixture(t, validTransportOperatorPolicyModule)
	if err := loadModularConfig(dir); err != nil {
		t.Fatal(err)
	}
	activation, err := CaptureActivationPolicy(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	captured, err := activation.Configuration(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := InspectOperatorPolicyForRecovery(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	const retained = "unresolved transaction"
	for _, change := range []string{moduleEditIntentName, migrationMarkerName, "environment"} {
		t.Run(change, func(t *testing.T) {
			if change == "environment" {
				t.Setenv("SYSWARDEN_OPERATOR_POLICY_RULES", "[]")
			} else {
				if err := root.WriteFile(change, []byte(retained), 0600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := root.Remove(change); err != nil {
						t.Error(err)
					}
				})
			}
			for _, candidate := range []*Config{GlobalConfig, captured, recovery} {
				if err := ReattestOperatorPolicySource(candidate); err == nil {
					t.Fatal("late configuration change passed source reinspection")
				}
				if path, err := OperatorPolicySourcePath(candidate); err == nil || path != "" {
					t.Fatal("unresolved source released a recovery path")
				}
			}
			if raw, err := root.ReadFile(operatorPolicyModulePath); err != nil || string(raw) != validTransportOperatorPolicyModule {
				t.Fatal("refusal changed the operator module")
			}
			if change != "environment" {
				if raw, err := root.ReadFile(change); err != nil || string(raw) != retained {
					t.Fatal("refusal changed the pending transaction")
				}
			}
		})
		if err := ReattestOperatorPolicySource(recovery); err != nil {
			t.Fatal("unchanged source was unavailable after resolution", err)
		}
	}
}

func TestOperatorPolicyPreservesMergedIngressDuringTransition(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	module := strings.Replace(validTransportOperatorPolicyModule, `"host"`, `"declared"`, 1)
	for _, change := range []string{"config.toml", "modules/10-network.toml", "modules/40-integrations.toml", "modules/98-new.toml"} {
		t.Run(change, func(t *testing.T) {
			dir := operatorPolicyFixture(t, module)
			if err := loadModularConfig(dir); err != nil {
				t.Fatal(err)
			}
			activation, err := CaptureActivationPolicy(t.Context(), dir)
			if err != nil {
				t.Fatal(err)
			}
			captured, err := activation.Configuration(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			for _, policy := range []*Config{GlobalConfig, captured} {
				if err := ReattestOperatorPolicySource(policy); err != nil {
					t.Fatal("unchanged effective inputs refused", err)
				}
			}
			const override = "[network]\nwhitelist_ips = ['192.0.2.12']\n"
			if err := root.WriteFile("next", []byte(override), 0600); err != nil {
				t.Fatal(err)
			}
			if err := root.Rename("next", change); err != nil {
				t.Fatal(err)
			}
			for _, policy := range []*Config{GlobalConfig, captured} {
				if path, err := OperatorPolicySourcePath(policy); err == nil || path != "" {
					t.Fatal("changed input retained live policy authority")
				}
			}
			// A separate source-only review must still work when product
			// modules have already been replaced or retired.
			recovery, err := InspectOperatorPolicyForRecovery(dir)
			if err != nil || !operatorPoliciesEqual(recovery.OperatorPolicy, captured.OperatorPolicy) {
				t.Fatal("independent typed recovery was lost", err)
			}
			for name, expected := range map[string]string{operatorPolicyModulePath: module, change: override} {
				if got, err := root.ReadFile(name); err != nil || string(got) != expected {
					t.Fatal("inspection altered a retained file")
				}
			}
		})
	}
}

func TestOperatorPolicyBindsNormalizedIntegration(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	dir := operatorPolicyFixture(t, validTransportOperatorPolicyModule)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	const path = "modules/40-integrations.toml"
	const prior = "[integrations.ha]\nenabled = true\ntoken = ''\npeer_ips = []\n"
	if err := root.WriteFile(path, []byte(prior), 0600); err != nil {
		t.Fatal(err)
	}
	if err := loadModularConfig(dir); err != nil {
		t.Fatal(err)
	}
	if err := ReattestOperatorPolicySource(GlobalConfig); err != nil {
		t.Fatal("verified compatibility rewrite invalidated the merged source", err)
	}
	if err := root.WriteFile(path, []byte(prior), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ReattestOperatorPolicySource(GlobalConfig); err == nil {
		t.Fatal("restoring the historical module revived a stale policy")
	}
}

func TestOperatorPolicyRuntimeIgnoresUnrelatedDirectoryEntries(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	dir := operatorPolicyFixture(t, validTransportOperatorPolicyModule)
	if err := loadModularConfig(dir); err != nil {
		t.Fatal(err)
	}
	before := GlobalConfig
	modules, err := os.OpenRoot(filepath.Join(dir, "modules"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = modules.Close() }()
	for i := 0; i < maximumModuleEditInputs+16; i++ {
		if err := modules.WriteFile(fmt.Sprintf("unrelated-%03d.toml.bak", i), []byte("unrelated"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := loadModularConfig(dir); err != nil {
		t.Fatal("runtime loader refused unrelated names", err)
	}
	for _, policy := range []*Config{before, GlobalConfig} {
		if path, err := OperatorPolicySourcePath(policy); err != nil || path != filepath.Join(dir, operatorPolicyModulePath) {
			t.Fatal("unrelated names prevented runtime reinspection", err)
		}
	}
	if _, err := PreviewConfiguration(t.Context(), dir); err == nil || !strings.Contains(err.Error(), "inventory limit") {
		t.Fatal("runtime inventory relaxed the preview limit", err)
	}
	if err := modules.WriteFile("98-added.toml", []byte("# late module\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, policy := range []*Config{before, GlobalConfig} {
		if path, err := OperatorPolicySourcePath(policy); err == nil || !strings.Contains(err.Error(), "inventory changed") || path != "" {
			t.Fatal("late TOML module escaped runtime reinspection", err)
		}
	}
}
