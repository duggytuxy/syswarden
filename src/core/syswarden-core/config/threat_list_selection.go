package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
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

func validateBlocklistSources(blocklists blocklistsConfig) error {
	selected := blocklists.ListChoice == ThreatListCustom
	if blocklists.IncludeStandard && (!selected || blocklists.SelectorVersion != ThreatListSelectorVersion) {
		return errors.New("network.blocklists.include_standard requires selector_version = 2 and list_choice = \"2\"")
	}
	if selected && blocklists.CustomURL == "" && blocklists.CustomURL6 == "" {
		return fmt.Errorf("network.blocklists.list_choice=2 requires at least one custom HTTPS URL")
	}
	// Check the final merged values. Setting a sidecar in a later module must
	// never silently replace a pin inherited from an earlier module.
	if err := validateCustomFeed(selected, blocklists.CustomURL, blocklists.CustomHash, blocklists.CustomSHA256Sidecar); err != nil {
		return fmt.Errorf("network.blocklists IPv4: %w", err)
	}
	if err := validateCustomFeed(selected, blocklists.CustomURL6, blocklists.CustomHash6, blocklists.CustomSHA256Sidecar6); err != nil {
		return fmt.Errorf("network.blocklists IPv6: %w", err)
	}
	return nil
}

func validateCustomFeed(selected bool, address, pin, sidecar string) error {
	if address == "" && pin == "" && sidecar == "" {
		return nil
	}
	if address == "" || (pin == "") == (sidecar == "") {
		return errors.New("custom HTTPS URLs and SHA-256 verification settings must be configured in matching pairs with exactly one pin or sidecar per feed")
	}
	if sidecar != "" {
		_, err := threatsource.ResolveSidecarURL(address, sidecar)
		return err
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(address, "#") {
		return errors.New("invalid custom blocklist URL")
	}
	if selected && threatsource.RetiredCritical(u) {
		return errors.New("custom threat-list selection points to the retired Critical Data-Shield resource; select an independent source")
	}
	return nil
}

func threatListTable(document map[string]any) map[string]any {
	network, _ := document["network"].(map[string]any)
	table, _ := network["blocklists"].(map[string]any)
	return table
}

var customThreatListKeys = [...]string{
	"custom_url", "custom_url_ipv6", "custom_hash", "custom_hash_ipv6",
	"custom_sha256_sidecar", "custom_sha256_sidecar_ipv6",
}

var threatListKeys = append([]string{"list_choice", "selector_version", "include_standard"}, customThreatListKeys[:]...)

// Each selector declaration owns its version. An override cannot borrow a
// different file's version to reinterpret an overlapping number.
type threatListSelection struct {
	custom           [len(customThreatListKeys)]string
	source           string
	standardSource   string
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
	// A later explicit false withdraws consent. An omitted setting must
	// never transfer an earlier opt-in to a different selector declaration.
	if enabled, present := table["include_standard"].(bool); present {
		selection.standardSource = ""
		if enabled {
			selection.standardSource = relative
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
		if canonical := strings.ToLower(key); key != canonical && slices.Contains(threatListKeys, canonical) {
			return fmt.Errorf("%s threat-list selection keys must use canonical lower case", relative)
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
	if option, present := table["include_standard"]; present {
		enabled, ok := option.(bool)
		if !ok {
			return fmt.Errorf("%s network.blocklists.include_standard must be a TOML boolean", relative)
		}
		if enabled && (value != int64(ThreatListSelectorVersion) || raw != ThreatListCustom) {
			return fmt.Errorf("%s include_standard = true requires selector_version = 2 and list_choice = \"2\" in the same [network.blocklists] table", relative)
		}
	}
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
	for _, name := range threatListKeys {
		key := strings.ToUpper(name)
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
	if selection.standardSource != "" && selection.standardSource != selection.source {
		return fmt.Errorf("%s cannot inherit include_standard = true from another selector. Explicitly set include_standard in the overriding table", selection.source)
	}
	v.Set("network.blocklists.include_standard", selection.standardSource != "")
	for index, key := range customThreatListKeys {
		v.Set("network.blocklists."+key, selection.custom[index])
	}
	v.Set("network.blocklists.list_choice", choice)
	v.Set("network.blocklists.selector_version", ThreatListSelectorVersion)
	return nil
}
