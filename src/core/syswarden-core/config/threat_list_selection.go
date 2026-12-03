package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"syswarden-core/pkg/threatsource"

	"github.com/spf13/viper"
)

const (
	ThreatListStandard        = "1"
	ThreatListCustom          = "2"
	ThreatListNone            = "3"
	ThreatListSelectorVersion = 2
)

var ErrRetiredCriticalList = errors.New("Critical Data-Shield is retired; the last accepted policy must be retained until an explicit replacement is approved")

const selectorInstructions = "set selector_version = 2 and list_choice in the same [network.blocklists] TOML table (1 Standard Data-Shield, 2 Custom feeds, 3 No lists)"

func legacyThreatListChoice(raw string) (string, error) {
	switch raw {
	case "1":
		return ThreatListStandard, nil
	case "2":
		return "", fmt.Errorf("%w; %s", ErrRetiredCriticalList, selectorInstructions)
	case "3":
		return ThreatListCustom, nil
	case "4":
		return ThreatListNone, nil
	default:
		return "", fmt.Errorf("invalid legacy threat-list choice %q; %s", raw, selectorInstructions)
	}
}

func validateSelectedThreatSource(choice, ipv4, ipv6 string) error {
	if choice == ThreatListCustom {
		for _, address := range []string{ipv4, ipv6} {
			u, err := url.Parse(address)
			if err == nil && threatsource.RetiredCritical(u) {
				return fmt.Errorf("custom threat-list selection points to the retired Critical Data-Shield resource; select an independent source")
			}
		}
	}
	return nil
}

func threatListTable(document map[string]any) map[string]any {
	network, _ := document["network"].(map[string]any)
	table, _ := network["blocklists"].(map[string]any)
	return table
}

var customThreatListKeys = [...]string{"custom_url", "custom_url_ipv6", "custom_hash", "custom_hash_ipv6"}

// Each selector declaration owns its version. An override cannot borrow a
// different file's version to reinterpret an overlapping number.
type threatListSelection struct {
	custom           [len(customThreatListKeys)]string
	source           string
	raw              string
	version          int64
	historicalMaster bool
	currentSeen      bool
}

func (selection *threatListSelection) record(relative string, document map[string]any, raw []byte) {
	if relative == "config.toml" {
		// The original v4.02.8 master predates schema_version. Only its
		// published byte-exact template establishes that provenance.
		selection.historicalMaster = document["schema_version"] == int64(1) ||
			fmt.Sprintf("%x", sha256.Sum256(raw)) == "da29ebbaf8461a018a0806871d94e243ba41da9f05a87370e7b61fe60fed2bff"
	}
	if schema, present := document["schema_version"]; relative != "config.toml" && present && schema != int64(1) {
		selection.historicalMaster = false
	}
	table := threatListTable(document)
	for index, key := range customThreatListKeys {
		if value, present := table[key].(string); present {
			selection.custom[index] = value
		}
	}
	if raw, ok := table["list_choice"].(string); ok {
		selection.source, selection.raw = relative, raw
		selection.version, _ = table["selector_version"].(int64)
		selection.currentSeen = selection.currentSeen || selection.version == ThreatListSelectorVersion
	}
}

func validateThreatListDocument(relative string, document map[string]any) error {
	table := threatListTable(document)
	for key := range table {
		switch strings.ToLower(key) {
		case "list_choice", "selector_version", "custom_url", "custom_url_ipv6", "custom_hash", "custom_hash_ipv6":
			if key != strings.ToLower(key) {
				return fmt.Errorf("%s threat-list selection keys must use canonical lower case", relative)
			}
		}
	}
	for _, key := range customThreatListKeys {
		if raw, present := table[key]; present {
			if _, ok := raw.(string); !ok {
				return fmt.Errorf("%s network.blocklists.%s must be a TOML string", relative, key)
			}
		}
	}
	raw, chosen := table["list_choice"]
	value, versioned := table["selector_version"]
	if !chosen && !versioned {
		return nil
	}
	version, _ := value.(int64)
	if versioned && (version != 1 && version != ThreatListSelectorVersion || !chosen) {
		return fmt.Errorf("%s requires a supported integer selector_version and a list_choice in the same table", relative)
	}
	choice, ok := raw.(string)
	if !ok || choice != "1" && choice != "2" && choice != "3" && (choice != "4" || version == ThreatListSelectorVersion) {
		return fmt.Errorf("%s has an invalid network.blocklists.list_choice for its selector_version; %s", relative, selectorInstructions)
	}
	return nil
}

func (selection threatListSelection) resolve(v *viper.Viper) error {
	for _, key := range []string{"LIST_CHOICE", "SELECTOR_VERSION", "CUSTOM_URL", "CUSTOM_URL_IPV6", "CUSTOM_HASH", "CUSTOM_HASH_IPV6"} {
		if _, exists := os.LookupEnv("SYSWARDEN_NETWORK_BLOCKLISTS_" + key); exists {
			return fmt.Errorf("SYSWARDEN_NETWORK_BLOCKLISTS_%s is unsupported; configure threat-list selection in TOML", key)
		}
	}
	choice := selection.raw
	switch {
	case selection.source == "":
		choice = ThreatListNone
		if v.GetString("core.install_profile") == StandardInstallProfile {
			choice = ThreatListStandard
		}
	case selection.version == ThreatListSelectorVersion:
		// Strict per-document validation has already checked the current value.
	case selection.version == 0 && (selection.currentSeen || !selection.historicalMaster) && (choice == "2" || choice == "3"):
		return fmt.Errorf("%s has an ambiguous unversioned threat-list selection; %s", selection.source, selectorInstructions)
	default:
		var err error
		choice, err = legacyThreatListChoice(choice)
		if err != nil {
			return fmt.Errorf("%s: %w", selection.source, err)
		}
	}
	for index, key := range customThreatListKeys {
		v.Set("network.blocklists."+key, selection.custom[index])
	}
	v.Set("network.blocklists.list_choice", choice)
	v.Set("network.blocklists.selector_version", ThreatListSelectorVersion)
	return nil
}
