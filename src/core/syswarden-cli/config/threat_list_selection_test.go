package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestThreatListSchemaUpgradeAndExplicitReplacement(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root := filepath.Join(t.TempDir(), "config")
	if err := EnsureDefaults(root); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		t.Helper()
		if err := writeSecureFileAtomically(filepath.Dir(filepath.Join(root, name)), filepath.Base(name), []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	master, err := configFixtureRoot(t, root).ReadFile("config.toml")
	if err != nil {
		t.Fatal(err)
	}
	const network = "modules/10-network.toml"
	const user = "modules/99-user.toml"
	const table = "[network.blocklists]\n"
	pins := "custom_url='https://fixture.invalid/v4'\ncustom_hash='" + strings.Repeat("a", 64) + "'\ncustom_url_ipv6='https://fixture.invalid/v6'\ncustom_hash_ipv6='sha256:" + strings.Repeat("b", 64) + "'\n"
	verify := func(want string, retired bool) {
		t.Helper()
		last := GlobalConfig
		before := directoryDigest(t, root)
		_, validateErr := ValidateModularConfig(root)
		value, _, getErr := GetValidatedModularValue(root, "network.blocklists.list_choice")
		loadErr := ParseConfig(root)
		for _, err := range []error{validateErr, getErr, loadErr} {
			if (err == nil) != (want != "") || errors.Is(err, ErrRetiredCriticalList) != retired {
				t.Fatalf("wanted %q, retired=%v, got %v", want, retired, err)
			}
		}
		if want == "" && GlobalConfig != last {
			t.Fatal("refusal replaced the last accepted policy")
		}
		if want != "" && (GlobalConfig.ListChoice != want || value != want) {
			t.Fatalf("effective list differs: runtime %q, get %q, want %q", GlobalConfig.ListChoice, value, want)
		}
		if want == ThreatListCustom && (GlobalConfig.CustomURL != "https://fixture.invalid/v4" || GlobalConfig.CustomURLIPv6 != "https://fixture.invalid/v6" || GlobalConfig.CustomHash != strings.Repeat("a", 64) || GlobalConfig.CustomHashIPv6 != "sha256:"+strings.Repeat("b", 64)) {
			t.Fatal("migration changed a custom source or digest")
		}
		after := directoryDigest(t, root)
		for name, digest := range before {
			if after[name] != digest {
				t.Fatalf("read changed %s", name)
			}
		}
	}
	verify(ThreatListNone, false)
	write("config.toml", strings.Replace(string(master), "schema_version = 2", "schema_version = 1", 1))
	for _, scenario := range []struct{ old, want string }{{"1", ThreatListStandard}, {"3", ThreatListCustom}, {"4", ThreatListNone}, {"2", ""}} {
		write(network, table+"list_choice='"+scenario.old+"'\n"+pins)
		verify(scenario.want, scenario.old == "2")
	}
	write(user, table+"selector_version=2\nlist_choice='2'\n"+pins)
	verify(ThreatListCustom, false)
	// Versionless v4 installations qualify only under the exact shipped master.
	var original map[string]string
	if err := json.Unmarshal(historicalDefaultModelsV4028, &original); err != nil {
		t.Fatal(err)
	}
	coreModule, err := configFixtureRoot(t, root).ReadFile(filepath.Join("modules", "00-core.toml"))
	if err != nil {
		t.Fatal(err)
	}
	write("modules/00-core.toml", strings.Replace(string(coreModule), "install_profile = 'unconfigured-v1'\n", "", 1))
	write("config.toml", original["config.toml"])
	write(user, "# No override\n")
	write(network, table+"list_choice='3'\n"+pins)
	verify(ThreatListCustom, false)
	write("config.toml", original["config.toml"]+"# changed by administrator\n")
	verify("", false)
	write(user, "# No override\n")
	write("modules/00-core.toml", string(coreModule))
	write("config.toml", string(master))
	write(network, table+"list_choice='3'\n"+pins)
	verify("", false)
	write(network, table+"selector_version=2\nlist_choice='1'\n"+pins)
	write(user, table+"list_choice='3'\n")
	verify("", false)
	write(user, table+"selector_version=1\nlist_choice='3'\n")
	verify(ThreatListCustom, false)
	write(user, table+"selector_version=2\nlist_choice='3'\n")
	verify(ThreatListNone, false)
	retiredURL := strings.Replace(pins, "https://fixture.invalid/v4", "https://raw.githubusercontent.com/duggytuxy/Data-Shield_IPv4_Blocklist/main/prod_critical_data-shield_ipv4_blocklist.txt", 1)
	write(user, table+"selector_version=2\nlist_choice='2'\n"+retiredURL)
	verify("", false)
	write(user, table+"selector_version=2\nlist_choice='3'\n"+retiredURL)
	verify(ThreatListNone, false)
	for _, invalid := range []string{"selector_version=2\n", "selector_version='2'\nlist_choice='1'\n", "selector_version=2\nlist_choice=3\n", "selector_version=3\nlist_choice='2'\n", "selector_version=2\nlist_choice='4'\n", "Selector_Version=2\nlist_choice='2'\n"} {
		write(user, table+invalid)
		verify("", false)
	}
}

func TestThreatListFlatMigrationPreservesCriticalUntilExplicitReplacement(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	dir := t.TempDir()
	source := filepath.Join(dir, "legacy.conf")
	target := filepath.Join(dir, "config")
	critical := strings.Replace(migrationFixture, `SYSWARDEN_LIST_CHOICE="3"`, `SYSWARDEN_LIST_CHOICE="2"`, 1)
	if err := os.WriteFile(source, []byte(critical), 0600); err != nil {
		t.Fatal(err)
	}
	m := Migrator{SourcePath: source, OutputDir: target}
	for _, err := range []error{ParseConfig(source), m.Run()} {
		if !errors.Is(err, ErrRetiredCriticalList) {
			t.Fatalf("expected retired Critical: %v", err)
		}
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("refused migration changed its destination: %v", err)
	}
	assertFileContent(t, source, critical)
	custom := critical + "\nSYSWARDEN_LIST_SELECTOR_VERSION=2\n"
	if err := os.WriteFile(source, []byte(custom), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ParseConfig(source); err != nil {
		t.Fatal(err)
	}
	if GlobalConfig.ListChoice != ThreatListCustom {
		t.Fatal("explicit replacement was lost")
	}
	if err := m.Run(); err != nil {
		t.Fatal(err)
	}
	if err := ParseConfig(target); err != nil {
		t.Fatal(err)
	}
	if GlobalConfig.ListChoice != ThreatListCustom || GlobalConfig.IncludeStandard || GlobalConfig.CustomHash != "sha256:"+strings.Repeat("a", 64) || GlobalConfig.CustomHashIPv6 != "sha256:"+strings.Repeat("b", 64) {
		t.Fatal("migrated selection or pins differ")
	}
}

func TestThreatListPriorTemplatesRemainExactRetirementVariants(t *testing.T) {
	root := filepath.Join(t.TempDir(), "config")
	models, err := DefaultModularFileVariants(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"config.toml", "modules/10-network.toml"} {
		old := map[string]bool{}
		for _, body := range models[path] {
			if path == "config.toml" && strings.Contains(body, "schema_version = 1\n") {
				old["master"] = true
			}
			if path != "config.toml" && !strings.Contains(body, "selector_version") {
				for _, choice := range []string{"1", "4"} {
					if strings.Contains(body, "list_choice = '"+choice+"'\n") {
						old[choice] = true
					}
				}
			}
		}
		if path == "config.toml" && !old["master"] || path != "config.toml" && (!old["1"] || !old["4"]) {
			t.Fatal("lost a historical generated variant", path)
		}
	}
}

func TestMissingFlatThreatListNeverSelectsAFeedDuringMigration(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root := t.TempDir()
	source := filepath.Join(root, "legacy.conf")
	input := strings.Replace(migrationFixture, `SYSWARDEN_LIST_CHOICE="3"`, "", 1)
	if err := os.WriteFile(source, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ParseConfig(source); err != nil || GlobalConfig.ListChoice != ThreatListNone {
		t.Fatal("unselected flat configuration was not inactive", err)
	}
	m := Migrator{SourcePath: source, OutputDir: filepath.Join(root, "config")}
	if err := m.Run(); err != nil {
		t.Fatal(err)
	}
	if err := ParseConfig(m.OutputDir); err != nil || GlobalConfig.ListChoice != ThreatListNone || FeedRefreshSelected(GlobalConfig) {
		t.Fatal("migration enabled an unselected remote feed", err)
	}
}

func TestThreatListRetirementBlocksHistoricalFirewallCompatibilityPublication(t *testing.T) {
	installHistoricalDefaultFirewallCompatibilityTestGlobals(t)
	root := writeHistoricalDefaultFirewallCompatibilityFixture(t)
	path := filepath.Join(root, "modules", "10-network.toml")
	raw := "[network.blocklists]\nlist_choice='2'\ncustom_url='https://fixture.invalid/v4'\ncustom_hash='" + strings.Repeat("a", 64) + "'\n"
	if err := configFixtureRoot(t, root).WriteFile(filepath.Join("modules", "10-network.toml"), []byte(raw), 0640); err != nil {
		t.Fatal(err)
	}
	plan, err := InspectHistoricalDefaultFirewallCompatibility(root)
	if plan != nil || !errors.Is(err, ErrRetiredCriticalList) {
		t.Fatalf("retired Critical allowed a compatibility plan: %v", err)
	}
	assertFileContent(t, path, raw)
	assertFileContent(t, filepath.Join(root, "modules", historicalDefaultCoreModuleName), historicalDefaultCoreModule)
}
