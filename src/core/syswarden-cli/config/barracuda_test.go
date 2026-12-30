package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const barracudaTable = "[integrations.barracuda]\n"

func TestBarracudaFreshAndPreviousDefaults(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root := filepath.Join(t.TempDir(), "config")
	if err := EnsureDefaults(root); err != nil {
		t.Fatal(err)
	}
	const path = "modules/40-integrations.toml"
	models, err := DefaultModularFileVariants(root)
	if err != nil {
		t.Fatal(err)
	}
	current, previous := models[path][0], models[path][1]
	older, err := freshIntegrations(previous, false)
	if err != nil || !slices.Contains(models[path], older) || strings.Replace(current, "[integrations.cloudflare]\nenabled = false\nmode = 'observe'\n\n", "", 1) != older {
		t.Fatal("lost the exact Barracuda-only template")
	}
	if !strings.Contains(current, barracudaTable+"enabled = false\nmax_ttl_seconds = 2592000\nmode = 'observe'\n") ||
		strings.Replace(older, barracudaTable+"enabled = false\nmax_ttl_seconds = 2592000\nmode = 'observe'\n\n", "", 1) != previous {
		t.Fatal("fresh integration template changed unrelated defaults or lost the prior template")
	}
	assertFileContent(t, filepath.Join(root, path), current)
	for _, template := range []string{current, older, previous} {
		if err := writeModuleFixture(filepath.Join(root, path), []byte(template), 0600); err != nil {
			t.Fatal(err)
		}
		before := directoryDigest(t, root)
		if err := EnsureDefaults(root); err != nil {
			t.Fatal(err)
		}
		if err := ParseConfig(root); err != nil || GlobalConfig.Barracuda != (BarracudaConfig{Mode: "observe", MaxTTLSeconds: 2592000}) {
			t.Fatal("fresh or earlier default did not remain disabled", err)
		}
		if !reflect.DeepEqual(before, directoryDigest(t, root)) {
			t.Fatal("loading old configuration changed its bytes")
		}
		for _, c := range []any{GlobalConfig, IntegrationsConfig{Barracuda: GlobalConfig.Barracuda}} {
			encoded, err := json.Marshal(c)
			if err != nil || strings.Contains(string(encoded), "Barracuda") {
				t.Fatal("disabled defaults changed the private policy encoding", err)
			}
		}
	}
	selected := previous + "\n" + barracudaTable + "enabled=true\nmode='observe'\n"
	if err := writeModuleFixture(filepath.Join(root, path), []byte(selected), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ParseConfig(root); err != nil || GlobalConfig.Barracuda != (BarracudaConfig{Enabled: true, Mode: "observe", MaxTTLSeconds: 2592000}) {
		t.Fatal("explicit selection omitted the default duration limit", err)
	}
	if err := writeModuleFixture(filepath.Join(root, "modules", userModuleName), []byte(barracudaTable+"enabled=false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ParseConfig(root); err != nil || GlobalConfig.Barracuda.Enabled {
		t.Fatal("local withdrawal did not override the integration file", err)
	}
	assertFileContent(t, filepath.Join(root, path), selected)
}

func TestBarracudaInterruptedPreviousStaging(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root := filepath.Join(t.TempDir(), "config")
	if err := EnsureDefaults(root); err != nil {
		t.Fatal(err)
	}
	previous, err := defaultModularFileModels(root, true)
	if err != nil {
		t.Fatal(err)
	}
	const relative = "modules/40-integrations.toml"
	path := filepath.Join(root, relative)
	if err := os.Remove(filepath.Join(root, "config.toml")); err != nil {
		t.Fatal(err)
	}
	if err := writeModuleFixture(path, []byte(previous[relative]+"\n# local edit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before := directoryDigest(t, root)
	if err := EnsureDefaults(root); err == nil || !reflect.DeepEqual(before, directoryDigest(t, root)) {
		t.Fatal("modified historical module authorized a fresh master")
	}
	if err := writeModuleFixture(path, []byte(previous[relative]), 0600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDefaults(root); err != nil {
		t.Fatal(err)
	}
	assertFileContent(t, path, previous[relative])
	if err := ParseConfig(root); err != nil || GlobalConfig.InstallProfile != UnconfiguredInstallProfile || GlobalConfig.Barracuda.Enabled {
		t.Fatal("staging retry changed the profile or selected observation", err)
	}
}

func TestBarracudaFlatProfileKeepsMigrationBytes(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root := t.TempDir()
	m := &Migrator{SourcePath: filepath.Join(root, "previous.conf"), OutputDir: filepath.Join(root, "config")}
	const source = "SYSWARDEN_INSTALL_PROFILE=unconfigured-v1\nSYSWARDEN_ENABLE_GEO=y\n"
	if err := writeModuleFixture(m.SourcePath, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	baseline, err := m.generateIntegrations(nil)
	if err != nil || strings.Contains(baseline, "barracuda") {
		t.Fatal("flat integration fallback changed", err)
	}
	if err := m.Run(); err != nil {
		t.Fatal(err)
	}
	assertFileContent(t, m.SourcePath+".migrated", source)
	assertFileContent(t, filepath.Join(m.OutputDir, "modules", "40-integrations.toml"), migratedDefaultsHeader+baseline)
	for _, content := range intentFixtureFiles(t, m.OutputDir) {
		if strings.Contains(content, "barracuda") {
			t.Fatal("flat migration introduced a fresh observation table")
		}
	}
	if err := ParseConfigForInspection(m.OutputDir); err != nil || GlobalConfig.InstallProfile != UnconfiguredInstallProfile ||
		!GlobalConfig.EnableGeo || GlobalConfig.Barracuda.Enabled {
		t.Fatal("flat migration changed the selected profile or inferred observation", err)
	}
}

func TestBarracudaObservationLifecycle(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	path := filepath.Join(root, "modules", "40-integrations.toml")
	const prior = "[integrations.ha]\nenabled=true\npeer_ips=['192.0.2.10']\ntoken='PRIVATE'\n" +
		"[integrations.bunkerweb]\nenabled=true\nscheduler_ips=['192.0.2.10']\n"
	if err := writeModuleFixture(path, []byte(prior), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ParseConfig(root); err != nil || !GlobalConfig.BunkerWebEnabled || GlobalConfig.Barracuda.Enabled {
		t.Fatal("existing BunkerWeb selection changed on upgrade", err)
	}
	const selection = barracudaTable + "enabled=true\nmode='observe'\nmax_ttl_seconds=1\n"
	if err := WriteValidatedUserModule(root, []byte(selection)); err != nil {
		t.Fatal(err)
	}
	before := GlobalConfig
	report, err := ValidateModularConfig(root)
	if err != nil || len(report.UnknownKeys) != 0 || !slices.Contains(report.ModulePlan, "Barracuda observation selected: true") {
		t.Fatal("observation missing from the validated module plan", err)
	}
	for key, want := range map[string]string{"enabled": "true", "mode": "observe", "max_ttl_seconds": "1"} {
		if got, set, err := GetValidatedModularValue(root, "integrations.barracuda."+key); err != nil || !set || got != want {
			t.Fatal("validated setting lost", key, err)
		}
	}
	preview, err := PreviewConfiguration(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := CaptureActivationPolicy(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	for _, effects := range [][]ConfigurationEffect{preview.Effects, policy.Review().Effects} {
		detail := effectText(effects)
		if !strings.Contains(detail, "Observation only") || !strings.Contains(detail, "no firewall writes") ||
			strings.Contains(detail, "PRIVATE") || strings.Contains(detail, "192.0.2.10") {
			t.Fatal("review disclosed private policy or misrepresented observation")
		}
	}
	effective, err := policy.Configuration(t.Context())
	if err != nil || GlobalConfig != before {
		t.Fatal("inspection published configuration", err)
	}
	if err := ParseConfig(root); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*Config{effective, GlobalConfig} {
		if !c.BunkerWebEnabled || !c.HAEnabled || c.HAToken != "PRIVATE" ||
			c.Barracuda != (BarracudaConfig{Enabled: true, Mode: "observe", MaxTTLSeconds: 1}) {
			t.Fatal("effective observation or independent protection changed")
		}
		encoded, err := json.Marshal(IntegrationsConfig{Barracuda: c.Barracuda})
		if err != nil || !strings.Contains(string(encoded), `"Barracuda":{"Enabled":true,"Mode":"observe","MaxTTLSeconds":1}`) {
			t.Fatal("observation missing from private activation encoding", err)
		}
	}
	if err := writeModuleFixture(user, []byte(barracudaTable+"enabled=false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := policy.Revalidate(t.Context()); err == nil {
		t.Fatal("disabled observation retained a stale approval")
	}
	if err := ParseConfig(root); err != nil || GlobalConfig.Barracuda.Enabled || !GlobalConfig.BunkerWebEnabled {
		t.Fatal("withdrawal changed independent protection", err)
	}
	assertFileContent(t, path, prior)
}

func TestBarracudaRefusesInvalidSettingsWithoutPublication(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	if err := ParseConfig(root); err != nil {
		t.Fatal(err)
	}
	last := GlobalConfig
	check := func(t *testing.T) {
		t.Helper()
		_, validateErr := ValidateModularConfig(root)
		_, _, getErr := GetValidatedModularValue(root, "integrations.barracuda.enabled")
		_, previewErr := PreviewConfiguration(t.Context(), root)
		_, captureErr := CaptureActivationPolicy(t.Context(), root)
		for _, err := range []error{validateErr, getErr, previewErr, captureErr, ParseConfig(root)} {
			if err == nil || strings.Contains(err.Error(), "PRIVATE") || GlobalConfig != last {
				t.Fatal("invalid setting accepted, exposed or published")
			}
		}
	}
	for _, invalid := range []string{
		"enabled=true", "enabled='true'\nmode='observe'", "enabled=1", "Enabled=true",
		"mode='enforce'", "enabled=true\nmode='enforce'", "mode='Observe'", "mode='PRIVATE'", "mode=1",
		"max_ttl_seconds=true", "max_ttl_seconds=1.5", "max_ttl_seconds=-1", "max_ttl_seconds=2592001",
		"max_ttl_seconds='1'", "max_ttl_seconds=0\nmode=''", "PRIVATE='PRIVATE'",
	} {
		if err := writeModuleFixture(user, []byte(barracudaTable+invalid+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		check(t)
	}
	for _, raw := range []string{
		"'integrations.barracuda.enabled'=true", "[integrations]\n'barracuda.mode'='enforce'",
		"[\"integrations.barracuda\"]\nenabled=true\nmode='observe'", "integrations=false",
		"[integrations.Barracuda]\nenabled=true", "integrations.barracuda=true", "[[integrations.barracuda]]",
	} {
		if err := writeModuleFixture(user, []byte(raw+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		check(t)
	}
	if err := writeModuleFixture(user, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"SYSWARDEN_INTEGRATIONS", "SYSWARDEN_INTEGRATIONS_BARRACUDA", "SYSWARDEN_INTEGRATIONS_BARRACUDA_ENABLED", "SYSWARDEN_INTEGRATIONS_BARRACUDA_MODE", "SYSWARDEN_INTEGRATIONS_BARRACUDA_MAX_TTL_SECONDS"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "PRIVATE")
			check(t)
		})
	}
}
