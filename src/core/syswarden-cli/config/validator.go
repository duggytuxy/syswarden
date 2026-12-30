package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-playground/validator/v10"
	"syswarden-cli/pkg/geoip"
)

var validate *validator.Validate
var interfaceNameRegex = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
var deniedConfiguredWhitelistPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("100:0:0:1::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3ffe::/16"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func init() {
	validate = validator.New()
	_ = validate.RegisterValidation("cidr", validateCIDR)
	_ = validate.RegisterValidation("canonical_cidr", validateCanonicalCIDR)
	_ = validate.RegisterValidation("cidr_slice", validateCIDRSlice)
	_ = validate.RegisterValidation("canonical_cidr_slice", validateCanonicalCIDRSlice)
	_ = validate.RegisterValidation("ip", validateIP)
	_ = validate.RegisterValidation("ip_slice", validateIPSlice)
	_ = validate.RegisterValidation("ip_or_cidr_slice", validateIPOrCIDRSlice)
	_ = validate.RegisterValidation("ha_peer_slice", validateHAPeerSlice)
	_ = validate.RegisterValidation("port", validatePort)
	_ = validate.RegisterValidation("port_slice", validatePortSlice)
	_ = validate.RegisterValidation("asn", validateASN)
	_ = validate.RegisterValidation("asn_slice", validateASNSlice)
	_ = validate.RegisterValidation("country_code", validateCountryCode)
	_ = validate.RegisterValidation("country_code_slice", validateCountryCodeSlice)
	_ = validate.RegisterValidation("duration", validateDuration)
	_ = validate.RegisterValidation("interface_list", validateInterfaceList)
	_ = validate.RegisterValidation("https_url_optional", validateHTTPSURLOptional)
	_ = validate.RegisterValidation("sha256_optional", validateSHA256Optional)
	_ = validate.RegisterValidation("absolute_path", validateAbsolutePath)
	_ = validate.RegisterValidation("absolute_path_optional", validateAbsolutePathOptional)
	_ = validate.RegisterValidation("log_path_or_auto", validateLogPathOrAuto)
	_ = validate.RegisterValidation("log_path_optional", validateLogPathOptional)
}

func validateConfig(config *ModularConfig) error {
	if config == nil {
		return fmt.Errorf("configuration must not be nil")
	}
	if config.SchemaVersion < 0 || config.SchemaVersion > CurrentSchemaVersion {
		return fmt.Errorf("unsupported schema_version %d", config.SchemaVersion)
	}
	if err := validateGeoIPCountryList("network.geo.blocked_countries", config.Network.Geo.BlockedCountries); err != nil {
		return err
	}
	if err := validateGeoIPCountryList("network.geo.allowed_countries", config.Network.Geo.AllowedCountries); err != nil {
		return err
	}
	if config.Network.PolicyMode == "lists" && (config.Network.Wireguard.Enabled || config.Security.L2.EnableL2 || config.Security.L2.ARPProtect || config.Network.Geo.Enabled || config.Network.ASN.Enabled || len(config.Security.Honeyports) != 0 || len(config.OperatorPolicy.Rules) != 0) {
		return fmt.Errorf("selected host firewall modules require explicit network.policy_mode = host or declared")
	}
	if err := config.SSH.Validate(); err != nil {
		return err
	}
	if err := validate.Struct(config); err != nil {
		return err
	}
	if _, err := ParseTrustedSyslogProducers(config.WAAP.TrustedSyslogProducers); err != nil {
		return fmt.Errorf("invalid waap.trusted_syslog_producers: %w", err)
	}
	if _, err := ParseTrustedLogProducers(config.WAAP.TrustedLogProducers); err != nil {
		return fmt.Errorf("invalid waap.trusted_log_producers: %w", err)
	}
	if err := ValidateOperatorPolicy(config.OperatorPolicy); err != nil {
		return err
	}
	if err := ValidateDeclaredPolicy(config.Network.PolicyMode, config.OperatorPolicy); err != nil {
		return err
	}
	if config.Network.PolicyMode == DeclaredPolicyMode {
		var ha string
		if config.Integrations.HA.Enabled {
			ha = strconv.Itoa(config.Integrations.HA.PeerPort)
		}
		var honey []string
		if config.Security.L2.LanMode {
			honey = config.Security.Honeyports
		}
		if err := ValidateDeclaredServicePorts(config.OperatorPolicy, config.Core.SSHPort, ha, honey); err != nil {
			return err
		}
	}
	if hasDuplicateStrings(config.Security.Honeyports) {
		return fmt.Errorf("security.honeyports must not contain duplicate ports")
	}
	if config.Network.Wireguard.Enabled && (config.Network.Wireguard.Port == "" || config.Network.Wireguard.Subnet == "") {
		return fmt.Errorf("network.wireguard.enabled requires a valid port and canonical subnet")
	}
	if config.Network.Wireguard.Enabled && config.Core.FirewallBackend != "nftables" {
		return fmt.Errorf("network.wireguard.enabled requires core.firewall_backend=nftables")
	}
	if config.Network.Wireguard.Subnet != "" && !validCanonicalIPv4Prefix(config.Network.Wireguard.Subnet) {
		return fmt.Errorf("network.wireguard.subnet must be a canonical IPv4 prefix")
	}
	if err := validateBlocklistSources(config.Network.Blocklists); err != nil {
		return err
	}
	if c := config.Integrations.Cloudflare; c != (CloudflareConfig{}) {
		if err := c.validate(); err != nil {
			return err
		}
	}
	if c := config.Integrations.Barracuda; c != (BarracudaConfig{}) {
		if err := c.validate(); err != nil {
			return err
		}
	}
	if config.Integrations.BunkerWeb.Enabled {
		if !config.Integrations.HA.Enabled {
			return fmt.Errorf("integrations.bunkerweb.enabled requires integrations.ha.enabled=true")
		}
		if config.Integrations.HA.Token == "" || strings.TrimSpace(config.Integrations.HA.Token) != config.Integrations.HA.Token {
			return fmt.Errorf("integrations.bunkerweb.enabled requires a non-empty integrations.ha.token without surrounding whitespace")
		}
		if len(config.Integrations.HA.PeerIPs) == 0 {
			return fmt.Errorf("integrations.bunkerweb.enabled requires at least one exact IP or canonical CIDR in integrations.ha.peer_ips")
		}
		if config.Integrations.HA.V2Enabled && len(config.Integrations.BunkerWeb.SchedulerIPs) == 0 {
			return fmt.Errorf("HA v2 BunkerWeb integration requires at least one exact IP or canonical CIDR in integrations.bunkerweb.scheduler_ips")
		}
		if config.Integrations.HA.V2Enabled {
			for _, scheduler := range config.Integrations.BunkerWeb.SchedulerIPs {
				canonical, err := CanonicalHAPeer(scheduler)
				if err != nil || canonical != scheduler {
					return fmt.Errorf("integrations.bunkerweb.scheduler_ips must contain canonical exact IPs or bounded CIDRs")
				}
			}
		}
	}
	if config.Integrations.HA.Enabled {
		if !validBearerToken(config.Integrations.HA.Token) {
			return fmt.Errorf("integrations.ha.token must be a non-empty bearer token without whitespace or control characters when HA is enabled")
		}
		if len(config.Integrations.HA.PeerIPs) == 0 {
			return fmt.Errorf("integrations.ha.peer_ips must contain at least one IP address or CIDR when HA is enabled")
		}
		if config.Network.Wireguard.Enabled && config.Core.SSHPort != "" {
			sshPort, _ := strconv.Atoi(config.Core.SSHPort)
			if sshPort == config.Integrations.HA.PeerPort {
				return fmt.Errorf("integrations.ha.peer_port must not equal core.ssh_port while WireGuard is enabled")
			}
		}
	}
	if config.Integrations.HA.V2Enabled {
		ha := config.Integrations.HA
		if !ha.Enabled || len(ha.PeerIPs) != 1 || !validHAIdentity(ha.ClusterID) || ha.Epoch == 0 ||
			!validHAIdentity(ha.NodeID) || !validHAIdentity(ha.PeerID) || ha.NodeID == ha.PeerID ||
			(ha.Role != "writer" && ha.Role != "standby") || ha.PeerTLSName != ha.PeerID ||
			!validCleanAbsolutePath(ha.V2SecretFile) || !validCleanAbsolutePath(ha.TLSCertFile) ||
			!validCleanAbsolutePath(ha.TLSKeyFile) || !validCleanAbsolutePath(ha.TLSCAFile) ||
			!validCleanAbsolutePath(ha.StateFile) || !validCleanAbsolutePath(ha.TransactionFile) || ha.StateFile == ha.TransactionFile ||
			ha.TransactionFile == ha.StateFile+".anchor.json" || ha.TransactionFile == ha.StateFile+".head.wal.json" ||
			ha.TransactionFile == ha.StateFile+".instance.lock" ||
			ha.HeartbeatIntervalSeconds < 1 || ha.HeartbeatIntervalSeconds > 60 ||
			ha.HeartbeatTimeoutSeconds < ha.HeartbeatIntervalSeconds*2 || ha.HeartbeatTimeoutSeconds > 120 ||
			ha.RequestTimeoutSeconds < 1 || ha.RequestTimeoutSeconds > 30 || len(ha.PeerCertSHA256) < 1 || len(ha.PeerCertSHA256) > 2 {
			return fmt.Errorf("integrations.ha v2 requires one cluster epoch, two static identities, one role, secure absolute paths, and bounded timing")
		}
		peer, err := netip.ParseAddr(ha.PeerIPs[0])
		if err != nil || peer.String() != ha.PeerIPs[0] || peer.Is4In6() || peer.Zone() != "" || peer.IsUnspecified() || peer.IsMulticast() ||
			peer.IsLoopback() || peer.IsLinkLocalUnicast() {
			return fmt.Errorf("integrations.ha v2 requires one exact peer address")
		}
		fingerprints := make(map[string]struct{}, len(ha.PeerCertSHA256))
		for _, fingerprint := range ha.PeerCertSHA256 {
			if len(fingerprint) != 64 {
				return fmt.Errorf("integrations.ha v2 peer certificate fingerprint is invalid")
			}
			if decoded, err := hex.DecodeString(fingerprint); err != nil || hex.EncodeToString(decoded) != fingerprint {
				return fmt.Errorf("integrations.ha v2 peer certificate fingerprint is invalid")
			}
			if _, duplicate := fingerprints[fingerprint]; duplicate {
				return fmt.Errorf("integrations.ha v2 peer certificate fingerprints must be unique")
			}
			fingerprints[fingerprint] = struct{}{}
		}
	}
	if config.Integrations.SIEM.Enabled {
		if config.Integrations.SIEM.IP == "" || config.Integrations.SIEM.Port == "" || config.Integrations.SIEM.Protocol == "" {
			return fmt.Errorf("integrations.siem.enabled requires a valid IP, port, and protocol")
		}
		if config.Integrations.SIEM.Protocol == "tls" && config.Integrations.SIEM.TLSCA == "" {
			return fmt.Errorf("integrations.siem.protocol=tls requires an absolute integrations.siem.tls_ca path")
		}
	}
	if config.Integrations.Webhooks.Enabled && config.Integrations.Webhooks.DiscordURL == "" &&
		config.Integrations.Webhooks.TeamsURL == "" && config.Integrations.Webhooks.SlackURL == "" {
		return fmt.Errorf("integrations.webhooks.enabled requires at least one HTTPS webhook URL")
	}
	wazuh := config.Integrations.Wazuh
	if err := validateWazuhAgentRequest(wazuh.Enabled, wazuh.InstallAgent, wazuh.AgentVersion); err != nil {
		return err
	}
	if wazuh.Enabled && (wazuh.IP == "" || wazuh.CommPort == "" || wazuh.EnrollPort == "") {
		return fmt.Errorf("enabled Wazuh configuration requires an IP, communication port, and enrollment port")
	}
	return nil
}

var haIdentityPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func validHAIdentity(value string) bool {
	return haIdentityPattern.MatchString(value)
}

func validCleanAbsolutePath(value string) bool {
	return value != "" && filepath.IsAbs(value) && filepath.Clean(value) == value
}

func validateCIDR(fl validator.FieldLevel) bool {
	cidr := fl.Field().String()
	if cidr == "" {
		return true
	}
	_, _, err := net.ParseCIDR(cidr)
	return err == nil
}

func validateCanonicalCIDR(fl validator.FieldLevel) bool {
	value := fl.Field().String()
	return value == "" || validCanonicalPrefix(value)
}

func validateCIDRSlice(fl validator.FieldLevel) bool {
	for _, cidr := range fl.Field().Interface().([]string) {
		if cidr == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return false
		}
	}
	return true
}

func validateCanonicalCIDRSlice(fl validator.FieldLevel) bool {
	values, ok := fl.Field().Interface().([]string)
	if !ok {
		return false
	}
	for _, value := range values {
		if value == "" || !validCanonicalPrefix(value) {
			return false
		}
	}
	return true
}

func validateIP(fl validator.FieldLevel) bool {
	value := fl.Field().String()
	if value == "" {
		return true
	}
	address, err := netip.ParseAddr(value)
	return err == nil && address.Zone() == "" && !address.Is4In6()
}

func validateIPSlice(fl validator.FieldLevel) bool {
	for _, ip := range fl.Field().Interface().([]string) {
		if ip == "" {
			continue
		}
		if net.ParseIP(ip) == nil {
			return false
		}
	}
	return true
}

func validateIPOrCIDRSlice(fl validator.FieldLevel) bool {
	values, ok := fl.Field().Interface().([]string)
	if !ok {
		return false
	}
	for _, value := range values {
		if !validConfiguredWhitelistEntry(value) {
			return false
		}
	}
	return true
}

func validConfiguredWhitelistEntry(value string) bool {
	if value == "" || strings.TrimSpace(value) != value {
		return false
	}
	var prefix netip.Prefix
	isHost := false
	if address, err := netip.ParseAddr(value); err == nil {
		if !address.IsValid() || address.Is4In6() || address.Zone() != "" || address.String() != value {
			return false
		}
		prefix = netip.PrefixFrom(address, address.BitLen())
		isHost = true
	} else {
		parsed, err := netip.ParsePrefix(value)
		if err != nil || !parsed.IsValid() || parsed.Addr().Is4In6() || parsed.Addr().Zone() != "" || parsed != parsed.Masked() || parsed.String() != value {
			return false
		}
		prefix = parsed
	}
	minimumBits := 64
	if prefix.Addr().Is4() {
		minimumBits = 24
	}
	if !isHost && prefix.Bits() < minimumBits {
		return false
	}
	if !prefix.Addr().IsGlobalUnicast() {
		return false
	}
	for _, denied := range deniedConfiguredWhitelistPrefixes {
		if prefix.Addr().BitLen() == denied.Addr().BitLen() &&
			(prefix.Contains(denied.Addr()) || denied.Contains(prefix.Addr())) {
			return false
		}
	}
	return true
}

// IsRetiredUnspecifiedWhitelistEntry identifies the two historical spellings
// that must be neutralized before policy validation. They are never published
// into a firewall whitelist.
func IsRetiredUnspecifiedWhitelistEntry(value string) bool {
	return value == "0.0.0.0" || value == "0.0.0.0/32"
}

func neutralizeRetiredUnspecifiedWhitelistEntries(values []string) ([]string, []string) {
	filtered := make([]string, 0, len(values))
	retired := make([]string, 0, 2)
	seenRetired := make(map[string]struct{}, 2)
	for _, value := range values {
		if IsRetiredUnspecifiedWhitelistEntry(value) {
			if _, seen := seenRetired[value]; !seen {
				retired = append(retired, value)
				seenRetired[value] = struct{}{}
			}
			continue
		}
		filtered = append(filtered, value)
	}
	return filtered, retired
}

// neutralizeRetiredUnspecifiedWhitelistText applies the same compatibility
// rule to the space- or comma-separated representation used by legacy
// configuration. Preserve the original text when no retired entry is found so
// unrelated legacy values remain byte-for-byte subject to their normal path.
func neutralizeRetiredUnspecifiedWhitelistText(value string) (string, []string) {
	values := strings.Fields(strings.ReplaceAll(value, ",", " "))
	filtered, retired := neutralizeRetiredUnspecifiedWhitelistEntries(values)
	if len(retired) == 0 {
		return value, nil
	}
	return strings.Join(filtered, " "), retired
}

// neutralizeRetiredUnspecifiedWhitelistConfig applies the compatibility rule
// at every boundary that constructs and validates an effective modular
// configuration. All other entries remain available to the strict validator.
func neutralizeRetiredUnspecifiedWhitelistConfig(value *ModularConfig) []string {
	if value == nil {
		return nil
	}
	filtered, retired := neutralizeRetiredUnspecifiedWhitelistEntries(value.Network.WhitelistIPs)
	if len(retired) != 0 {
		value.Network.WhitelistIPs = filtered
	}
	return retired
}

func retiredUnspecifiedWhitelistDiagnostic(value string) string {
	return fmt.Sprintf(
		"network.whitelist_ips value %q (ignored; exact IGMP control traffic is handled internally)",
		value,
	)
}

func validateHAPeerSlice(fl validator.FieldLevel) bool {
	values, ok := fl.Field().Interface().([]string)
	if !ok {
		return false
	}
	for _, value := range values {
		if _, err := CanonicalHAPeer(value); err != nil {
			return false
		}
	}
	return true
}

// CanonicalHAPeer validates and canonicalizes one exact HA peer address or
// inbound peer network. Network scopes are deliberately limited so a bypassed
// configuration loader cannot turn HA trust into a broad network allowlist.
func CanonicalHAPeer(value string) (string, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return "", fmt.Errorf("HA peer must not be empty or whitespace padded")
	}
	if address, err := netip.ParseAddr(value); err == nil {
		if address.Is4In6() || address.Zone() != "" {
			return "", fmt.Errorf("HA peer must be an unmapped and unzoned address")
		}
		return address.String(), nil
	}

	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.IsValid() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
		return "", fmt.Errorf("HA peer must be an exact IP address or canonical CIDR")
	}
	if prefix != prefix.Masked() {
		return "", fmt.Errorf("HA peer CIDR must not contain host bits")
	}
	minimumBits := 64
	if prefix.Addr().Is4() {
		minimumBits = 24
	}
	if prefix.Bits() < minimumBits {
		return "", fmt.Errorf("HA peer CIDR is broader than /%d", minimumBits)
	}
	return prefix.String(), nil
}

func validatePort(fl validator.FieldLevel) bool {
	port := fl.Field().String()
	if port == "" {
		return true
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	return p > 0 && p <= 65535
}

func validatePortSlice(fl validator.FieldLevel) bool {
	for _, port := range fl.Field().Interface().([]string) {
		if port == "" {
			continue
		}
		p, err := strconv.Atoi(port)
		if err != nil || p <= 0 || p > 65535 {
			return false
		}
	}
	return true
}

func validateASN(fl validator.FieldLevel) bool {
	asn := trimASNPrefix(fl.Field().String())
	if asn == "" {
		return true
	}
	value, err := strconv.ParseUint(asn, 10, 32)
	return err == nil && value <= 4294967295
}

func validateASNSlice(fl validator.FieldLevel) bool {
	for _, asn := range fl.Field().Interface().([]string) {
		asnTrim := trimASNPrefix(asn)
		if asnTrim == "" {
			return false
		}
		if value, err := strconv.ParseUint(asnTrim, 10, 32); err != nil || value > 4294967295 {
			return false
		}
	}
	return true
}

func trimASNPrefix(value string) string {
	if strings.HasPrefix(value, "AS") || strings.HasPrefix(value, "as") {
		return value[2:]
	}
	return value
}

func validateCountryCode(fl validator.FieldLevel) bool {
	code := fl.Field().String()
	if code == "" {
		return true
	}
	return isSupportedCountryCode(code)
}

func validateCountryCodeSlice(fl validator.FieldLevel) bool {
	for _, code := range fl.Field().Interface().([]string) {
		if !isSupportedCountryCode(code) {
			return false
		}
	}
	return true
}

func validateGeoIPCountryList(field string, codes []string) error {
	for _, code := range codes {
		normalized, err := geoip.ValidateCountryCodes(code)
		if err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		if len(normalized) != 1 || !strings.EqualFold(code, normalized[0]) {
			return fmt.Errorf("%s: invalid ISO 3166 alpha-2 country code %q", field, code)
		}
	}
	return nil
}

func isSupportedCountryCode(code string) bool {
	normalized, err := geoip.ValidateCountryCodes(code)
	return err == nil && len(normalized) == 1 && strings.EqualFold(code, normalized[0])
}

func validateDuration(fl validator.FieldLevel) bool {
	duration := fl.Field().String()
	if duration == "" {
		return true
	}
	_, err := time.ParseDuration(duration)
	return err == nil
}

func validCanonicalPrefix(value string) bool {
	prefix, err := netip.ParsePrefix(value)
	return err == nil && prefix.Addr().Zone() == "" && !prefix.Addr().Is4In6() && prefix == prefix.Masked()
}

func validCanonicalIPv4Prefix(value string) bool {
	prefix, err := netip.ParsePrefix(value)
	return err == nil && prefix.Addr().Is4() && !prefix.Addr().Is4In6() && prefix == prefix.Masked()
}

func validateInterfaceList(fl validator.FieldLevel) bool {
	value := fl.Field().String()
	if value == "" {
		return true
	}
	parts := strings.Split(value, ",")
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		if part == "" || strings.TrimSpace(part) != part || !interfaceNameRegex.MatchString(part) {
			return false
		}
		if _, exists := seen[part]; exists {
			return false
		}
		seen[part] = struct{}{}
	}
	return true
}

func validateHTTPSURLOptional(fl validator.FieldLevel) bool {
	value := fl.Field().String()
	if value == "" {
		return true
	}
	parsed, err := url.ParseRequestURI(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Fragment == ""
}

func validateSHA256Optional(fl validator.FieldLevel) bool {
	value := fl.Field().String()
	if value == "" {
		return true
	}
	if strings.HasPrefix(value, "sha256:") {
		value = strings.TrimPrefix(value, "sha256:")
		if value == "" {
			return false
		}
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func validateAbsolutePath(fl validator.FieldLevel) bool {
	return validAbsolutePath(fl.Field().String(), false)
}

func validateAbsolutePathOptional(fl validator.FieldLevel) bool {
	value := fl.Field().String()
	return value == "" || validAbsolutePath(value, false)
}

func validateLogPathOrAuto(fl validator.FieldLevel) bool {
	return validLogPatternList(fl.Field().String(), true)
}

func validateLogPathOptional(fl validator.FieldLevel) bool {
	return validLogPatternList(fl.Field().String(), false)
}

func validLogPatternList(value string, allowAuto bool) bool {
	if value == "" {
		return true
	}
	if allowAuto && value == "auto" {
		return true
	}
	patterns := strings.Fields(value)
	if len(patterns) == 0 || strings.Join(patterns, " ") != value {
		return false
	}
	seen := make(map[string]struct{}, len(patterns))
	for _, pattern := range patterns {
		if !validAbsolutePath(pattern, true) {
			return false
		}
		if _, err := filepath.Match(pattern, pattern); err != nil {
			return false
		}
		if _, duplicate := seen[pattern]; duplicate {
			return false
		}
		seen[pattern] = struct{}{}
	}
	return true
}

func validAbsolutePath(value string, allowGlob bool) bool {
	if value == "" || !filepath.IsAbs(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return false
	}
	for _, part := range strings.Split(filepath.ToSlash(value), "/") {
		if part == ".." {
			return false
		}
	}
	if !allowGlob && strings.ContainsAny(value, "*?[") {
		return false
	}
	return filepath.Clean(value) == value
}

func validBearerToken(value string) bool {
	return value != "" && len(value) <= 4096 && strings.IndexFunc(value, func(character rune) bool {
		return unicode.IsSpace(character) || unicode.IsControl(character)
	}) < 0
}

func hasDuplicateStrings(values []string) bool {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			return true
		}
		seen[value] = struct{}{}
	}
	return false
}
