package config

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	maximumOperatorPolicyRules = 64
	operatorPolicyModulePath   = "modules/99-user.toml"
)

var operatorPolicyIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type OperatorPolicyFamily string
type OperatorPolicyDirection string
type OperatorPolicyProtocol string
type OperatorPolicyICMPType string
type OperatorPolicyAction string

const (
	OperatorPolicyFamilyIPv4 OperatorPolicyFamily = "ipv4"
	OperatorPolicyFamilyIPv6 OperatorPolicyFamily = "ipv6"

	OperatorPolicyDirectionIngress OperatorPolicyDirection = "ingress"

	OperatorPolicyProtocolICMP   OperatorPolicyProtocol = "icmp"
	OperatorPolicyProtocolICMPv6 OperatorPolicyProtocol = "icmpv6"
	OperatorPolicyProtocolTCP    OperatorPolicyProtocol = "tcp"
	OperatorPolicyProtocolUDP    OperatorPolicyProtocol = "udp"

	OperatorPolicyTypeEchoRequest OperatorPolicyICMPType = "echo-request"

	OperatorPolicyActionAccept OperatorPolicyAction = "accept"
)

// OperatorPolicyConfig is the closed, typed operator-owned policy surface.
// Rules are intentionally limited to ICMP echo requests and single TCP or UDP
// destination ports in this schema.
type OperatorPolicyConfig struct {
	Rules []OperatorPolicyRule `mapstructure:"rules"`
}

type OperatorPolicyRule struct {
	ID              string                  `mapstructure:"id"`
	Family          OperatorPolicyFamily    `mapstructure:"family"`
	Direction       OperatorPolicyDirection `mapstructure:"direction"`
	Protocol        OperatorPolicyProtocol  `mapstructure:"protocol"`
	ICMPType        OperatorPolicyICMPType  `mapstructure:"type"`
	DestinationPort uint16                  `mapstructure:"destination_port"`
	Source          string                  `mapstructure:"source"`
	Action          OperatorPolicyAction    `mapstructure:"action"`
}

type validatedOperatorPolicyRule struct {
	id       string
	family   OperatorPolicyFamily
	protocol OperatorPolicyProtocol
	port     uint16
	source   netip.Prefix
}

type operatorPolicySourceAttestation struct {
	modulesDir string
	identity   *secureFileIdentity
	inputs     *mergedConfigSnapshot
	mode       string
	policy     OperatorPolicyConfig
}

// Bind the effective mode too. Switching out of declared mode can enable
// listener discovery even when every typed rule remains identical.
func (c *Config) bindOperatorPolicySource(modulesDir string, identity *secureFileIdentity, inputs *mergedConfigSnapshot) {
	c.operatorPolicySource = &operatorPolicySourceAttestation{
		modulesDir: filepath.Clean(modulesDir), identity: identity, inputs: inputs,
		mode: c.FirewallPolicyMode, policy: cloneOperatorPolicy(c.OperatorPolicy),
	}
}

func cloneOperatorPolicy(config OperatorPolicyConfig) OperatorPolicyConfig {
	return OperatorPolicyConfig{Rules: append([]OperatorPolicyRule(nil), config.Rules...)}
}

func operatorPoliciesEqual(left, right OperatorPolicyConfig) bool {
	if len(left.Rules) != len(right.Rules) {
		return false
	}
	for index := range left.Rules {
		if left.Rules[index] != right.Rules[index] {
			return false
		}
	}
	return true
}

// validateOperatorPolicyDocument validates the security-sensitive subtree from
// the raw TOML representation before Viper can apply weak type coercions. The
// subtree is accepted only from the exact operator-owned module.
func validateOperatorPolicyDocument(relative string, document map[string]any) error {
	for name := range document {
		if canonicalOperatorPolicyKey(name) == "operator_policy" && name != "operator_policy" {
			return fmt.Errorf("%s contains non-canonical operator_policy key %q", relative, name)
		}
	}

	rawPolicy, present := document["operator_policy"]
	if !present {
		return nil
	}
	if relative != operatorPolicyModulePath {
		return fmt.Errorf("operator_policy may be declared only in %s, not %s", operatorPolicyModulePath, relative)
	}
	policy, ok := rawPolicy.(map[string]any)
	if !ok {
		return fmt.Errorf("%s operator_policy must be a TOML table", relative)
	}
	for key := range policy {
		if key != "rules" {
			return fmt.Errorf("%s operator_policy contains unknown key %q", relative, key)
		}
	}
	rawRules, present := policy["rules"]
	if !present {
		return nil
	}
	rules, ok := rawRules.([]any)
	if !ok {
		return fmt.Errorf("%s operator_policy.rules must be an array of TOML tables", relative)
	}
	if len(rules) > maximumOperatorPolicyRules {
		return fmt.Errorf("%s operator_policy.rules exceeds the %d-rule limit", relative, maximumOperatorPolicyRules)
	}

	typed := OperatorPolicyConfig{Rules: make([]OperatorPolicyRule, 0, len(rules))}
	for index, rawRule := range rules {
		rule, ok := rawRule.(map[string]any)
		if !ok {
			return fmt.Errorf("%s operator_policy.rules[%d] must be a TOML table", relative, index)
		}
		for key := range rule {
			switch key {
			case "id", "family", "direction", "protocol", "type", "destination_port", "source", "action":
			default:
				return fmt.Errorf("%s operator_policy.rules[%d] contains unknown key %q", relative, index, key)
			}
		}
		readString := func(key string) (string, error) {
			value, exists := rule[key]
			if !exists {
				return "", fmt.Errorf("%s operator_policy.rules[%d] is missing required key %q", relative, index, key)
			}
			text, ok := value.(string)
			if !ok {
				return "", fmt.Errorf("%s operator_policy.rules[%d].%s must be a string", relative, index, key)
			}
			return text, nil
		}

		id, err := readString("id")
		if err != nil {
			return err
		}
		family, err := readString("family")
		if err != nil {
			return err
		}
		direction, err := readString("direction")
		if err != nil {
			return err
		}
		protocol, err := readString("protocol")
		if err != nil {
			return err
		}
		icmpType := ""
		if value, exists := rule["type"]; exists {
			var ok bool
			icmpType, ok = value.(string)
			if !ok {
				return fmt.Errorf("%s operator_policy.rules[%d].type must be a string", relative, index)
			}
		}
		var destinationPort uint16
		if value, exists := rule["destination_port"]; exists {
			port, ok := value.(int64)
			if !ok || port < 1 || port > 65535 {
				return fmt.Errorf("%s operator_policy.rules[%d].destination_port must be an integer from 1 to 65535", relative, index)
			}
			destinationPort = uint16(port)
		}
		source, err := readString("source")
		if err != nil {
			return err
		}
		action, err := readString("action")
		if err != nil {
			return err
		}
		typed.Rules = append(typed.Rules, OperatorPolicyRule{
			ID:              id,
			Family:          OperatorPolicyFamily(family),
			Direction:       OperatorPolicyDirection(direction),
			Protocol:        OperatorPolicyProtocol(protocol),
			ICMPType:        OperatorPolicyICMPType(icmpType),
			DestinationPort: destinationPort,
			Source:          source,
			Action:          OperatorPolicyAction(action),
		})
	}
	if err := ValidateOperatorPolicy(typed); err != nil {
		return fmt.Errorf("%s: %w", relative, err)
	}
	return nil
}

func canonicalOperatorPolicyKey(value string) string {
	return strings.ToLower(strings.ReplaceAll(value, "-", "_"))
}

func rejectOperatorPolicyEnvironment() error {
	var names []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "SYSWARDEN_OPERATOR_POLICY") {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	return fmt.Errorf("operator_policy environment override %s is forbidden; declare rules only in %s", names[0], operatorPolicyModulePath)
}

// ValidateOperatorPolicy revalidates every closed operator policy invariant.
// Firewall compilation must call it defensively before consuming a policy.
func ValidateOperatorPolicy(policy OperatorPolicyConfig) error {
	if len(policy.Rules) > maximumOperatorPolicyRules {
		return fmt.Errorf("operator_policy.rules exceeds the %d-rule limit", maximumOperatorPolicyRules)
	}
	seenIDs := make(map[string]struct{}, len(policy.Rules))
	validated := make([]validatedOperatorPolicyRule, 0, len(policy.Rules))
	for index, rule := range policy.Rules {
		if !operatorPolicyIDPattern.MatchString(rule.ID) {
			return fmt.Errorf("operator_policy.rules[%d].id must match %s", index, operatorPolicyIDPattern.String())
		}
		if _, duplicate := seenIDs[rule.ID]; duplicate {
			return fmt.Errorf("operator_policy.rules contains duplicate id %q", rule.ID)
		}
		seenIDs[rule.ID] = struct{}{}

		if rule.Direction != OperatorPolicyDirectionIngress {
			return fmt.Errorf("operator_policy rule %q direction must be %q", rule.ID, OperatorPolicyDirectionIngress)
		}
		if rule.Action != OperatorPolicyActionAccept {
			return fmt.Errorf("operator_policy rule %q action must be %q", rule.ID, OperatorPolicyActionAccept)
		}
		if rule.Family != OperatorPolicyFamilyIPv4 && rule.Family != OperatorPolicyFamilyIPv6 {
			return fmt.Errorf("operator_policy rule %q family must be %q or %q", rule.ID, OperatorPolicyFamilyIPv4, OperatorPolicyFamilyIPv6)
		}
		switch rule.Protocol {
		case OperatorPolicyProtocolTCP, OperatorPolicyProtocolUDP:
			if rule.ICMPType != "" || rule.DestinationPort == 0 {
				return fmt.Errorf("operator_policy rule %q protocol %q requires one destination_port and no type", rule.ID, rule.Protocol)
			}
		case OperatorPolicyProtocolICMP, OperatorPolicyProtocolICMPv6:
			if rule.ICMPType != OperatorPolicyTypeEchoRequest {
				return fmt.Errorf("operator_policy rule %q type must be %q", rule.ID, OperatorPolicyTypeEchoRequest)
			}
			if rule.DestinationPort != 0 {
				return fmt.Errorf("operator_policy rule %q ICMP must not declare destination_port", rule.ID)
			}
			if rule.Family == OperatorPolicyFamilyIPv4 && rule.Protocol != OperatorPolicyProtocolICMP {
				return fmt.Errorf("operator_policy rule %q requires protocol %q for family %q", rule.ID, OperatorPolicyProtocolICMP, rule.Family)
			}
			if rule.Family == OperatorPolicyFamilyIPv6 && rule.Protocol != OperatorPolicyProtocolICMPv6 {
				return fmt.Errorf("operator_policy rule %q requires protocol %q for family %q", rule.ID, OperatorPolicyProtocolICMPv6, rule.Family)
			}
		default:
			return fmt.Errorf("operator_policy rule %q protocol is unsupported", rule.ID)
		}

		source, err := canonicalOperatorPolicySource(rule.Source, rule.Family)
		if err != nil {
			return fmt.Errorf("operator_policy rule %q source: %w", rule.ID, err)
		}
		for _, existing := range validated {
			if existing.family != rule.Family || existing.protocol != rule.Protocol || existing.port != rule.DestinationPort {
				continue
			}
			if existing.source.Contains(source.Addr()) || source.Contains(existing.source.Addr()) {
				return fmt.Errorf("operator_policy rules %q and %q have equivalent or overlapping sources", existing.id, rule.ID)
			}
		}
		validated = append(validated, validatedOperatorPolicyRule{id: rule.ID, family: rule.Family, protocol: rule.Protocol, port: rule.DestinationPort, source: source})
	}
	return nil
}

// Runtime loading ignores unrelated entries. Scan names in bounded batches
// and keep only the original TOML inventory, even if the directory grows.
func verifyOperatorPolicyInventory(directory *os.File, expectedNames []string) error {
	remaining := make(map[string]struct{}, len(expectedNames))
	for _, name := range expectedNames {
		remaining[name] = struct{}{}
	}
	for {
		names, err := directory.Readdirnames(128)
		for _, name := range names {
			if filepath.Ext(name) != ".toml" {
				continue
			}
			if _, ok := remaining[name]; !ok {
				return fmt.Errorf("TOML module inventory changed after policy validation")
			}
			delete(remaining, name)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if len(remaining) != 0 {
		return fmt.Errorf("TOML module inventory changed after policy validation")
	}
	return nil
}

// ReattestOperatorPolicySource checks the retained mode, rules and exact
// descriptor-rooted 99-user.toml identity. Only a policy that was empty
// from the start may omit the source check.
func ReattestOperatorPolicySource(config *Config) error {
	if config == nil {
		return fmt.Errorf("operator policy configuration is nil")
	}
	attestation := config.operatorPolicySource
	if attestation == nil && len(config.OperatorPolicy.Rules) == 0 {
		return nil
	}
	if attestation == nil || attestation.identity == nil || attestation.modulesDir == "" {
		return fmt.Errorf("non-empty operator policy has no source attestation")
	}
	if config.FirewallPolicyMode != attestation.mode || !operatorPoliciesEqual(config.OperatorPolicy, attestation.policy) {
		return fmt.Errorf("operator policy snapshot changed after validation")
	}
	// A pending edit or migration can leave the original module in place
	// while the rest of the configuration is in transition. Check both
	// sides of the read without attempting transaction recovery.
	configDir := filepath.Dir(attestation.modulesDir)
	if err := rejectMigrationInProgress(configDir); err != nil {
		return err
	}
	// The effective policy can also depend on SSH, HA, trusted networks
	// and other exceptions supplied outside the administrator module.
	// Only recovery after retirement can rely on the typed source alone.
	if attestation.inputs != nil {
		if err := attestation.inputs.revalidateWithInventory(configDir, tomlEditTarget{}, nil, verifyOperatorPolicyInventory); err != nil {
			return fmt.Errorf("operator policy source identity changed after validation: %w", err)
		}
	} else {
		root, err := openConfigDirectory(attestation.modulesDir, false, 0)
		if err != nil {
			return fmt.Errorf("open operator policy source directory: %w", err)
		}
		defer func() { _ = root.Close() }()
		if err := revalidateOptionalSecureFile(root, userModuleName, filepath.Join(attestation.modulesDir, userModuleName), attestation.identity); err != nil {
			return fmt.Errorf("operator policy source identity changed after validation: %w", err)
		}
	}
	if err := rejectOperatorPolicyEnvironment(); err != nil {
		return err
	}
	return rejectMigrationInProgress(configDir)
}

func canonicalOperatorPolicySource(value string, family OperatorPolicyFamily) (netip.Prefix, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return netip.Prefix{}, fmt.Errorf("must not be empty or whitespace padded")
	}
	if address, err := netip.ParseAddr(value); err == nil {
		if address.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("must not contain a zone")
		}
		if address.Is4In6() {
			return netip.Prefix{}, fmt.Errorf("must not be an IPv4-mapped IPv6 address")
		}
		if address.String() != value {
			return netip.Prefix{}, fmt.Errorf("must be a canonical IP address or CIDR")
		}
		if family == OperatorPolicyFamilyIPv4 && !address.Is4() || family == OperatorPolicyFamilyIPv6 && !address.Is6() {
			return netip.Prefix{}, fmt.Errorf("address family does not match %q", family)
		}
		return netip.PrefixFrom(address, address.BitLen()), nil
	}

	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.IsValid() {
		return netip.Prefix{}, fmt.Errorf("must be a canonical IP address or CIDR")
	}
	if prefix.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("must not contain a zone")
	}
	if prefix.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("must not be an IPv4-mapped IPv6 address")
	}
	if prefix.String() != value || prefix != prefix.Masked() {
		return netip.Prefix{}, fmt.Errorf("must be a canonical IP address or CIDR")
	}
	if family == OperatorPolicyFamilyIPv4 && !prefix.Addr().Is4() || family == OperatorPolicyFamilyIPv6 && !prefix.Addr().Is6() {
		return netip.Prefix{}, fmt.Errorf("address family does not match %q", family)
	}
	return prefix, nil
}
