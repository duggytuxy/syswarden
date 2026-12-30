package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/viper"
)

// StandardInstallProfile retains the existing list-1 profile's missing-key
// semantics. Neither profile authorizes host mutation or retires protection.
const StandardInstallProfile = "standard-v1"

// UnconfiguredInstallProfile is the fresh package template: no threat list or
// optional module is selected until the administrator configures TOML.
const UnconfiguredInstallProfile = "unconfigured-v1"

// ApprovedWazuhAgentVersion is the exact package target selectable in TOML.
const ApprovedWazuhAgentVersion = "5.0.0"

const (
	wazuhEnabledKey = "integrations.wazuh.enabled"
	wazuhInstallKey = "integrations.wazuh.install_agent"
	wazuhVersionKey = "integrations.wazuh.agent_version"
)

func validateWazuhAgentRequest(enabled, install bool, version string) error {
	switch {
	case install && !enabled:
		return fmt.Errorf("integrations.wazuh.install_agent requires enabled = true")
	case install && version != ApprovedWazuhAgentVersion:
		return fmt.Errorf("integrations.wazuh.install_agent requires agent_version = %q", ApprovedWazuhAgentVersion)
	case !install && version != "":
		return fmt.Errorf("integrations.wazuh.agent_version requires install_agent = true")
	}
	return nil
}

var optionalModuleKeys = []string{
	"network.blocklists.osint_enabled", "waap.enabled", "waap.log_bridge_enabled", "security.detection_enabled",
}

// Historical module switches retain their old defaults on upgrade. A fresh
// profile requires an actual TOML value for every optional activation.
var freshModuleKeys = []string{
	"core.hardening_enabled", "core.cis_l2_hardening",
	"network.geo.enabled", "network.asn.enabled", "network.wireguard.enabled",
	"network.blocklists.use_spamhaus", "network.saas.allow_monitors",
	"security.l2.enable_l2", "security.l2.arp_protect", "security.l2.lan_mode",
	"security.compliance.enable_watchdog", "integrations.ha.enabled", "integrations.ha.v2_enabled",
	"integrations.siem.enabled", "integrations.webhooks.enabled",
	"integrations.bunkerweb.enabled", wazuhEnabledKey, "integrations.saas.enabled",
}

// Historical profiles default several optional modules on. Package selection
// must come from TOML even for those profiles. Pin the values before decoding.
func resolveWazuhAgentRequest(v *viper.Viper) error {
	if !v.IsSet(wazuhInstallKey) && !v.IsSet(wazuhVersionKey) {
		return nil
	}
	install, ok := v.Get(wazuhInstallKey).(bool)
	if !v.InConfig(wazuhInstallKey) || !ok {
		return fmt.Errorf("%s requires an explicit TOML boolean", wazuhInstallKey)
	}
	_, override := os.LookupEnv("SYSWARDEN_INTEGRATIONS_WAZUH_ENABLED")
	enabled := !override && v.InConfig(wazuhEnabledKey) && v.Get(wazuhEnabledKey) == true
	var version string
	if v.InConfig(wazuhVersionKey) {
		version, _ = v.Get(wazuhVersionKey).(string)
	}
	if err := validateWazuhAgentRequest(enabled, install, version); err != nil {
		return err
	}
	v.Set(wazuhInstallKey, install)
	if install {
		v.Set(wazuhEnabledKey, enabled)
		v.Set(wazuhVersionKey, version)
	}
	return nil
}

// Resolve only the newly introduced switches. Missing switches in historical
// installations preserve their old behavior; missing switches in this profile
// remain disabled. Environment variables cannot grant module consent.
func resolveOptionalModules(v *viper.Viper) error {
	if err := rejectCloudflareEnvironment(); err != nil {
		return err
	}
	if err := rejectBarracudaEnvironment(); err != nil {
		return err
	}
	keys := append([]string{"core.install_profile", "network.policy_mode", wazuhInstallKey, wazuhVersionKey}, optionalModuleKeys...)
	for _, key := range keys {
		env := "SYSWARDEN_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
		if _, present := os.LookupEnv(env); present {
			return fmt.Errorf("%s is unsupported; select modules in TOML", env)
		}
	}
	if err := resolveWazuhAgentRequest(v); err != nil {
		return err
	}
	profile := v.GetString("core.install_profile")
	if profile != "" && profile != StandardInstallProfile && profile != UnconfiguredInstallProfile {
		return fmt.Errorf("unsupported core.install_profile %q", profile)
	}
	v.Set("core.install_profile", profile)
	if profile == StandardInstallProfile || profile == UnconfiguredInstallProfile {
		for _, key := range freshModuleKeys {
			env := "SYSWARDEN_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
			if _, present := os.LookupEnv(env); present {
				return fmt.Errorf("%s is unsupported for the fresh profile; select modules in TOML", env)
			}
			selected := false
			if v.InConfig(key) {
				selected = v.GetBool(key)
			}
			v.Set(key, selected)
		}
		for key, value := range map[string]string{"waap.bruteforce_logs": "", "waap.modsec_logs": ""} {
			if !v.InConfig(key) {
				v.SetDefault(key, value)
			}
		}
	}
	mode := "host"
	if profile == StandardInstallProfile || profile == UnconfiguredInstallProfile {
		mode = "lists"
	}
	if v.IsSet("network.policy_mode") {
		mode = v.GetString("network.policy_mode")
	}
	if mode != "host" && mode != "lists" && mode != DeclaredPolicyMode {
		return fmt.Errorf("network.policy_mode must be host, declared or lists")
	}
	v.Set("network.policy_mode", mode)
	for _, key := range optionalModuleKeys {
		selected := profile == ""
		if v.IsSet(key) {
			selected = v.GetBool(key)
		}
		v.Set(key, selected)
	}
	// The bridge publishes to the SYSwarden WAAP socket. Refuse a selected
	// producer with no selected consumer instead of enabling either implicitly.
	if v.GetBool("waap.log_bridge_enabled") && !v.GetBool("waap.enabled") {
		return fmt.Errorf("waap.log_bridge_enabled requires explicit waap.enabled=true; no module was enabled automatically")
	}
	return nil
}

func validateOptionalModuleDocument(relative string, document map[string]any) error {
	if err := validateCloudflareDocument(relative, document); err != nil {
		return err
	}
	if err := validateBarracudaDocument(relative, document); err != nil {
		return err
	}
	if err := validateThreatListDocument(relative, document); err != nil {
		return err
	}
	// Viper treats dots inside quoted TOML keys as path separators. Refuse
	// aliases before merging so they cannot impersonate a typed selection.
	for key := range document {
		switch strings.ToLower(key) {
		case "network.policy_mode":
			return fmt.Errorf("%s requires canonical network policy TOML keys", relative)
		case "integrations.wazuh", wazuhEnabledKey, wazuhInstallKey, wazuhVersionKey:
			return fmt.Errorf("%s requires canonical Wazuh TOML keys", relative)
		}
	}
	integrations, _ := document["integrations"].(map[string]any)
	for key := range integrations {
		switch strings.ToLower(key) {
		case "wazuh.enabled", "wazuh.install_agent", "wazuh.agent_version":
			return fmt.Errorf("%s requires canonical Wazuh TOML keys", relative)
		}
	}
	keys := append([]string{"core.install_profile", "network.policy_mode", wazuhInstallKey, wazuhVersionKey}, optionalModuleKeys...)
	keys = append(keys, freshModuleKeys...)
	for _, key := range keys {
		value, present, err := canonicalModuleSelection(relative, document, key)
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		if key == "core.install_profile" {
			profile, ok := value.(string)
			if !ok || (profile != "" && profile != StandardInstallProfile && profile != UnconfiguredInstallProfile) {
				return fmt.Errorf("%s core.install_profile must be %q, %q or empty for historical configuration", relative, StandardInstallProfile, UnconfiguredInstallProfile)
			}
		} else if key == "network.policy_mode" {
			mode, ok := value.(string)
			if mode == DeclaredPolicyMode && relative != operatorPolicyModulePath {
				return fmt.Errorf("declared policy and rules must share %s", operatorPolicyModulePath)
			}
			if !ok || (mode != "host" && mode != "lists" && mode != DeclaredPolicyMode) {
				return fmt.Errorf("%s network.policy_mode must be host, declared or lists", relative)
			}
		} else if key == wazuhVersionKey {
			version, ok := value.(string)
			if !ok || version != ApprovedWazuhAgentVersion {
				return fmt.Errorf("%s %s must be the TOML string %q", relative, key, ApprovedWazuhAgentVersion)
			}
		} else if _, ok := value.(bool); !ok {
			return fmt.Errorf("%s %s must be a TOML boolean", relative, key)
		}
	}
	return nil
}

func canonicalModuleSelection(relative string, document map[string]any, key string) (any, bool, error) {
	var value any = document
	present := true
	wazuh := key == wazuhEnabledKey || key == wazuhInstallKey || key == wazuhVersionKey
	for _, part := range strings.Split(key, ".") {
		table, ok := value.(map[string]any)
		if !ok {
			return nil, false, fmt.Errorf("%s selection parent must be a TOML table", relative)
		}
		for name := range table {
			// Wazuh package consent also excludes aliases Viper lowercases on merge.
			if name != part && (strings.EqualFold(name, part) || wazuh && strings.ToLower(name) == part) {
				return nil, false, fmt.Errorf("%s selection keys must use canonical lower case", relative)
			}
		}
		value, present = table[part]
		if !present {
			break
		}
	}
	return value, present, nil
}

// DeclaredPolicyMode disables listener discovery while retaining the host policy.
const DeclaredPolicyMode = "declared"

// ValidateDeclaredPolicy runs after the operator rules have been type checked.
func ValidateDeclaredPolicy(mode string, policy OperatorPolicyConfig) error {
	if mode != DeclaredPolicyMode {
		return nil
	}
	for _, rule := range policy.Rules {
		if rule.Protocol == OperatorPolicyProtocolTCP || rule.Protocol == OperatorPolicyProtocolUDP {
			return nil
		}
	}
	return fmt.Errorf("declared policy requires an explicit TCP or UDP operator rule")
}

// ValidateDeclaredServicePorts checks configured reservations during review
// and effective ports at activation. A TCP reservation never consumes UDP.
func ValidateDeclaredServicePorts(policy OperatorPolicyConfig, ssh, ha string, honey []string) error {
	reserved := map[string]bool{"62026": true, "62027": true}
	reserved[ssh], reserved[ha] = true, true
	for _, port := range honey {
		reserved[port] = true
	}
	for _, rule := range policy.Rules {
		if rule.Protocol == OperatorPolicyProtocolTCP && reserved[strconv.Itoa(int(rule.DestinationPort))] {
			return fmt.Errorf("declared TCP rule conflicts with a reserved service or honeyport")
		}
	}
	return nil
}
