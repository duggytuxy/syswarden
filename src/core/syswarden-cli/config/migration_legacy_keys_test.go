package config

import (
	"maps"
	"reflect"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func migrationRenderedFields(t *testing.T, raw map[string]string) map[string]any {
	t.Helper()
	m := &Migrator{}
	master, err := m.masterConfigContent(raw)
	if err != nil {
		t.Fatal(err)
	}
	modules, err := m.renderModules(raw)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]any{}
	var flatten func(string, map[string]any)
	flatten = func(prefix string, table map[string]any) {
		for key, value := range table {
			path := prefix + key
			if child, ok := value.(map[string]any); ok {
				flatten(path+".", child)
			} else {
				fields[path] = value
			}
		}
	}
	for _, document := range append(modules, renderedModule{content: master}) {
		var table map[string]any
		if err := toml.Unmarshal([]byte(document.content), &table); err != nil {
			t.Fatal(err)
		}
		flatten("", table)
	}
	return fields
}

func TestMigrationOperatorKeysMatchGeneratedFields(t *testing.T) {
	fixture, err := (&Migrator{}).ParseFromMemory(migrationFixture)
	if err != nil {
		t.Fatal(err)
	}
	// Use a distinguishable input for each field that the fixture leaves at
	// its rendered default, plus the profile and switches used by the migrator.
	for key, value := range map[string]string{
		"SYSWARDEN_ENTERPRISE_MODE": "y", "SYSWARDEN_WHITELIST_INFRA": "n",
		"SYSWARDEN_ENABLE_GEO": "n", "SYSWARDEN_ENABLE_ASN": "n",
		"SYSWARDEN_BRUTEFORCE_WINDOW": "90", "SYSWARDEN_SECURE_WIPE_CONF": "y",
		"SYSWARDEN_HA_PEER_PORT": "60261", "SYSWARDEN_SIEM_PORT": "6515",
		"SYSWARDEN_SIEM_PROTO": "tcp", "SYSWARDEN_WAZUH_COMM_PORT": "1516",
		"SYSWARDEN_WAZUH_ENROLL_PORT": "1517", "SYSWARDEN_LIST_SELECTOR_VERSION": "2",
	} {
		fixture[key] = value
	}
	generatorOnly := map[string]string{
		"SYSWARDEN_INSTALL_PROFILE": UnconfiguredInstallProfile, "SYSWARDEN_POLICY_MODE": "lists",
		"SYSWARDEN_ENABLE_OSINT": "n", "SYSWARDEN_ENABLE_DETECTION": "n", "SYSWARDEN_ENABLE_WATCHDOG": "n",
		"SYSWARDEN_ENABLE_WAAP": "n", "SYSWARDEN_ENABLE_LOG_BRIDGE": "n",
	}
	maps.Copy(fixture, generatorOnly)
	for alias, canonical := range runtimeLegacyAliases {
		fixture[alias] = fixture[canonical]
	}
	recognized := maps.Clone(generatorOnly)
	for _, key := range runtimeLegacyMigrationKeys {
		recognized[key] = fixture[key]
	}
	if len(recognized) != len(migrationLegacyFields) {
		t.Fatalf("expected %d recognized inputs, got %d", len(recognized), len(migrationLegacyFields))
	}
	for key := range recognized {
		t.Run(key, func(t *testing.T) {
			before := map[string]string{}
			switch key {
			case "SYSWARDEN_ENABLE_WG":
				before["SYSWARDEN_FIREWALL_BACKEND"] = "nftables"
			case "SYSWARDEN_LIST_SELECTOR_VERSION":
				before["SYSWARDEN_LIST_CHOICE"] = "3"
			}
			input := maps.Clone(before)
			input[key] = fixture[key]
			old, next := migrationRenderedFields(t, before), migrationRenderedFields(t, input)
			got := migrationOperatorKeys(map[string]string{key: fixture[key]})
			changes := map[string]bool{}
			for path, value := range next {
				if previous, present := old[path]; !present || !reflect.DeepEqual(previous, value) {
					changes[path] = true
				}
			}
			if changes["network.blocklists.list_choice"] {
				changes["network.blocklists.selector_version"] = true
			}
			if len(changes) == 0 || !maps.Equal(got, changes) {
				t.Fatalf("selected paths %v differ from changed generated fields %v", got, changes)
			}
		})
	}
}

func TestMigrationOperatorKeysPreserveExplicitPresence(t *testing.T) {
	raw := map[string]string{
		"SYSWARDEN_ENTERPRISE_MODE": "n", "SYSWARDEN_SSH_PORT": "", "SYSWARDEN_HA_ENABLED": "y",
		"SYSWARDEN_ALLOW_MONITORS": "n", "SYSWARDEN_ALLOW_SAAS_MONITORS": "n",
		"SYSWARDEN_WEB_TOKEN": "retired", "UNKNOWN_USER_KEY": "ignored",
	}
	normalized, err := normalizeHistoricalLegacyMap(raw)
	if err != nil || normalized["SYSWARDEN_BUNKERWEB_ENABLED"] != "n" {
		t.Fatal("historical HA normalization fixture is invalid")
	}
	want := map[string]bool{"core.enterprise_mode": true, "core.ssh_port": true, "integrations.ha.enabled": true, "network.saas.allow_monitors": true}
	if got := migrationOperatorKeys(raw); !maps.Equal(got, want) {
		t.Fatalf("raw presence selected unexpected fields: %v", got)
	}
	if got := migrationOperatorKeys(nil); len(got) != 0 {
		t.Fatalf("empty source claimed fields: %v", got)
	}
}
