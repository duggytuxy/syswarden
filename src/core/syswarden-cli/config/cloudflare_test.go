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

const cfTable = "[integrations.cloudflare]\n"
const cfSelection = cfTable + "enabled=true\nmode='observe'\nzone='example.org'\nhostname='shop.example.org'\n"

func cloudflareFixture(t *testing.T, root string) (string, string) {
	t.Helper()
	const key = "modules/40-integrations.toml"
	models, err := DefaultModularFileModels(root)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, key)
	assertFileContent(t, path, models[key])
	return path, models[key]
}

func TestCloudflareSelectionKeepsPriorIntegrationAndBindsScope(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	path, defaults := cloudflareFixture(t, root)
	if !strings.Contains(defaults, cfTable+"enabled = false\nmode = 'observe'\n") {
		t.Fatal("missing dormant default")
	}
	if err := ParseConfig(root); err != nil || !GlobalConfig.Cloudflare.IsZero() {
		t.Fatal("fresh opt-in", err)
	}
	encoded, err := json.Marshal(GlobalConfig)
	if err != nil || strings.Contains(string(encoded), "Cloudflare") {
		t.Fatal("changed the disabled activation encoding")
	}
	const other = "[integrations.barracuda]\nenabled=true\nmode='observe'\n"
	if err := WriteValidatedUserModule(root, []byte(other+cfSelection)); err != nil {
		t.Fatal(err)
	}
	report, err := ValidateModularConfig(root)
	if err != nil || len(report.UnknownKeys) != 0 || !slices.Contains(report.ModulePlan, "Cloudflare observation selected: true") {
		t.Fatal("selection missing from plan", err)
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
		desc := effectText(effects)
		if !strings.Contains(desc, "Firewall Events") || strings.Contains(desc, "example.org") {
			t.Fatal("missing or disclosing preview")
		}
	}
	effective, err := policy.Configuration(t.Context())
	if err != nil || !effective.Cloudflare.ObservationSelected() || effective.Cloudflare.Hostname != "shop.example.org" || !effective.Barracuda.Enabled {
		t.Fatal("incorrect effective selection", err)
	}
	if err := writeModuleFixture(user, []byte(other+strings.Replace(cfSelection, "shop.", "news.", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if policy.Revalidate(t.Context()) == nil {
		t.Fatal("hostname change kept approval")
	}
	if err := WriteValidatedUserModule(root, []byte(other+cfTable+"enabled=false\n")); err != nil {
		t.Fatal(err)
	}
	if err := ParseConfig(root); err != nil || GlobalConfig.Cloudflare.Enabled || !GlobalConfig.Barracuda.Enabled {
		t.Fatal("independent selection lost", err)
	}
	assertFileContent(t, path, defaults)
}

func TestCloudflareInterruptedEarlierProfileRequiresExactBytes(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, _ := initializedUserModule(t)
	path, data := cloudflareFixture(t, root)
	old := strings.Replace(data, cfTable+"enabled = false\nmode = 'observe'\n\n", "", 1)
	if !strings.Contains(old, barracudaTable) || strings.Contains(old, cfTable) {
		t.Fatal("invalid earlier profile")
	}
	if err := os.Remove(filepath.Join(root, "config.toml")); err != nil {
		t.Fatal(err)
	}
	if err := writeModuleFixture(path, []byte(old+"# preserve\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before := directoryDigest(t, root)
	if EnsureDefaults(root) == nil || !reflect.DeepEqual(before, directoryDigest(t, root)) {
		t.Fatal("edited profile repaired as generated")
	}
	if err := writeModuleFixture(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDefaults(root); err != nil {
		t.Fatal(err)
	}
	assertFileContent(t, path, old)
	if err := ParseConfig(root); err != nil || GlobalConfig.Cloudflare.Enabled || GlobalConfig.Barracuda.Enabled {
		t.Fatal("staging changed the selection", err)
	}
}
