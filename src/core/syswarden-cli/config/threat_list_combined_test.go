package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const combinedTable = "[network.blocklists]\n"
const combinedSelector = "selector_version=2\nlist_choice='2'\ninclude_standard=true\n"

func TestCombinedFeedsActivationAndLAN(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	if err := ParseConfig(root); err != nil || GlobalConfig.IncludeStandard {
		t.Fatal("fresh profile selected a combined feed", err)
	}
	// An IPv6-only custom feed still needs the independent Standard IPv4 quorum.
	source := combinedTable + "custom_url_ipv6='https://private-feed.invalid/v6'\ncustom_sha256_sidecar_ipv6='https://private-check.invalid/v6?version=PRIVATE'\n"
	if err := writeModuleFixture(filepath.Join(root, "modules", "90-feed.toml"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	for _, lan := range []bool{false, true} {
		body := combinedTable + combinedSelector
		if lan {
			body += "[security.l2]\nlan_mode=true\n"
		}
		if err := writeModuleFixture(user, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if err := ParseConfig(root); err != nil || !GlobalConfig.IncludeStandard || GlobalConfig.ListChoice != ThreatListCustom || FeedRefreshSelected(GlobalConfig) == lan {
			t.Fatal("wrong combined selection or scheduling", err)
		}
		if value, set, err := GetValidatedModularValue(root, "network.blocklists.include_standard"); err != nil || !set || value != "true" {
			t.Fatal("validated opt-in lost", err)
		}
		report, err := ValidateModularConfig(root)
		if err != nil || len(report.UnknownKeys) != 0 {
			t.Fatal("combined configuration not recognized", err)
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
		if err != nil || !effective.IncludeStandard || effective.CustomURLIPv6 == "" || effective.CustomSHA256SidecarIPv6 == "" || effective.LANMode != lan {
			t.Fatal("activation lost the combined policy", err)
		}
		review := policy.Review()
		for _, description := range []string{strings.Join(report.ModulePlan, "\n"), strings.Join(preview.ModulePlan, "\n"), strings.Join(review.ModulePlan, "\n"), effectText(preview.Effects), effectText(review.Effects)} {
			if !strings.Contains(description, "Custom feeds") || !strings.Contains(description, "Standard Data-Shield IPv4") || !strings.Contains(description, "mirror quorum") || strings.Contains(description, "LAN mode suppresses") != lan || strings.Contains(description, ".invalid") || strings.Contains(description, "PRIVATE") {
				t.Fatal("incomplete or unredacted combined feed review")
			}
		}
		if err := CheckHistoricalNativeThreatList(t.Context(), root, filepath.Join(root, "legacy.conf")); !errors.Is(err, ErrRetiredCriticalList) {
			t.Fatal("the historical reader could reinterpret the current selection", err)
		}
	}
}

func TestCombinedFeedsRequireExplicitSelectorAndVerifiedSources(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root, user := initializedUserModule(t)
	pin := "custom_url='https://feed.invalid/list'\ncustom_hash='" + strings.Repeat("a", 64) + "'\n"
	if err := writeModuleFixture(user, []byte(combinedTable+combinedSelector+pin), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ParseConfig(root); err != nil || !GlobalConfig.IncludeStandard {
		t.Fatal("valid pinned feed rejected", err)
	}
	accepted := GlobalConfig
	write := func(override string) {
		t.Helper()
		if err := writeModuleFixture(filepath.Join(root, "modules", "zz-local.toml"), []byte(combinedTable+override), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, override := range []string{
		"include_standard=true\n", "include_standard='true'\n", "include_standard=1\n", "Include_Standard=false\n",
		"list_choice='2'\ninclude_standard=true\n",
		"selector_version=1\nlist_choice='3'\ninclude_standard=true\n",
		"selector_version=2\nlist_choice='1'\ninclude_standard=true\n",
		"selector_version=2\nlist_choice='3'\ninclude_standard=true\n",
		"selector_version=2\nlist_choice='2'\n",
		"selector_version=1\nlist_choice='3'\n",
		"selector_version=2\nlist_choice='3'\n",
		"custom_hash=''\n", "custom_hash=''\ncustom_url=''\n", "custom_sha256_sidecar='auto'\n",
	} {
		write(override)
		_, checkErr := ValidateModularConfig(root)
		_, previewErr := PreviewConfiguration(t.Context(), root)
		_, approvalErr := CaptureActivationPolicy(t.Context(), root)
		if checkErr == nil || previewErr == nil || approvalErr == nil || ParseConfig(root) == nil || GlobalConfig != accepted {
			t.Fatalf("unsafe override accepted or published: %q", override)
		}
	}
	write(combinedSelector)
	if err := ParseConfig(root); err != nil || !GlobalConfig.IncludeStandard {
		t.Fatal("explicit combined override rejected", err)
	}
	write("include_standard=false\n")
	if err := ParseConfig(root); err != nil || GlobalConfig.IncludeStandard || GlobalConfig.ListChoice != ThreatListCustom {
		t.Fatal("withdrawal changed the custom feed", err)
	}
	write("selector_version=2\nlist_choice='3'\ninclude_standard=false\n")
	if err := ParseConfig(root); err != nil || GlobalConfig.IncludeStandard || GlobalConfig.ListChoice != ThreatListNone || FeedRefreshSelected(GlobalConfig) {
		t.Fatal("explicit no-list reconfiguration failed", err)
	}
	t.Setenv("SYSWARDEN_NETWORK_BLOCKLISTS_INCLUDE_STANDARD", "true")
	if err := ParseConfig(root); err == nil || GlobalConfig.IncludeStandard {
		t.Fatal("environment granted consent")
	}
}

func TestCombinedFeedsUnavailableInFlatMigration(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	root := t.TempDir()
	flat := filepath.Join(root, "legacy.conf")
	target := filepath.Join(root, "config")
	for _, key := range []string{"SYSWARDEN_INCLUDE_STANDARD", "SYSWARDEN_NETWORK_BLOCKLISTS_INCLUDE_STANDARD"} {
		raw := migrationFixture + "\n" + key + "=true\n"
		if err := os.WriteFile(flat, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		m := Migrator{SourcePath: flat, OutputDir: target}
		for _, err := range []error{ParseConfig(flat), CheckHistoricalNativeThreatList(t.Context(), target, flat), m.Run()} {
			if err == nil || !strings.Contains(err.Error(), "include_standard") {
				t.Fatal("flat opt-in was lost or accepted", err)
			}
		}
		assertFileContent(t, flat, raw)
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Fatal("refusal wrote migration output", err)
		}
	}
}

func TestCombinedFeedsActivationEncoding(t *testing.T) {
	lists := BlocklistsConfig{SelectorVersion: ThreatListSelectorVersion, ListChoice: ThreatListCustom}
	wire, err := json.Marshal(lists)
	if err != nil || strings.Contains(string(wire), "IncludeStandard") {
		t.Fatal("inactive selection changed activation bytes", err)
	}
	lists.IncludeStandard = true
	wire, err = json.Marshal(lists)
	if err != nil || !strings.Contains(string(wire), "\"IncludeStandard\":true") {
		t.Fatal("opt-in is not bound to activation", err)
	}
}
