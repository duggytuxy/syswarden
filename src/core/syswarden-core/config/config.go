package config

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/viper"
)

const CurrentSchemaVersion = 2

// supportedGeoIPCountryCodeText mirrors the release-bound ISO 3166 alpha-2
// contract validated by the CLI's embedded GeoIP snapshot.
const supportedGeoIPCountryCodeText = "ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw"

var (
	loadMu                     sync.Mutex
	supportedGeoIPCountryCodes = strings.Fields(supportedGeoIPCountryCodeText)
	deniedWhitelistPrefixes    = []netip.Prefix{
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
)

type Diagnostics struct {
	SchemaVersion  int
	Historical     bool
	UnknownKeys    []string
	DeprecatedKeys []string
}

type runtimeConfig struct {
	SchemaVersion  int                  `mapstructure:"schema_version"`
	Core           coreConfig           `mapstructure:"core"`
	Network        networkConfig        `mapstructure:"network"`
	Security       securityConfig       `mapstructure:"security"`
	WAAP           waapConfig           `mapstructure:"waap"`
	Integrations   integrationsConfig   `mapstructure:"integrations"`
	OperatorPolicy OperatorPolicyConfig `mapstructure:"operator_policy"`
	User           userConfig           `mapstructure:"user"`
}

type coreConfig struct {
	InstallProfile  string `mapstructure:"install_profile"`
	ConfigDir       string `mapstructure:"config_dir"`
	EnterpriseMode  bool   `mapstructure:"enterprise_mode"`
	LogLevel        string `mapstructure:"log_level"`
	FirewallBackend string `mapstructure:"firewall_backend"`
	Hardening       bool   `mapstructure:"hardening_enabled"`
	CISL2Hardening  bool   `mapstructure:"cis_l2_hardening"`
	SecureWipeConf  bool   `mapstructure:"secure_wipe_conf"`
	SSHPort         string `mapstructure:"ssh_port"`
}

type networkConfig struct {
	PolicyMode     string           `mapstructure:"policy_mode"`
	WhitelistInfra bool             `mapstructure:"whitelist_infra"`
	LanSubnets     []string         `mapstructure:"lan_subnets"`
	WhitelistIPs   []string         `mapstructure:"whitelist_ips"`
	Interfaces     string           `mapstructure:"interfaces"`
	Geo            geoConfig        `mapstructure:"geo"`
	ASN            asnConfig        `mapstructure:"asn"`
	SaaS           saasConfig       `mapstructure:"saas"`
	WireGuard      wireGuardConfig  `mapstructure:"wireguard"`
	Blocklists     blocklistsConfig `mapstructure:"blocklists"`
}

type geoConfig struct {
	Enabled bool     `mapstructure:"enabled"`
	Blocked []string `mapstructure:"blocked_countries"`
	Allowed []string `mapstructure:"allowed_countries"`
}

type asnConfig struct {
	Enabled bool     `mapstructure:"enabled"`
	Blocked []string `mapstructure:"blocked_asns"`
	Allowed []string `mapstructure:"allowed_asns"`
}

type saasConfig struct {
	AllowMonitors bool `mapstructure:"allow_monitors"`
}

type wireGuardConfig struct {
	Enabled bool   `mapstructure:"enabled"`
	Port    string `mapstructure:"port"`
	Subnet  string `mapstructure:"subnet"`
}

type blocklistsConfig struct {
	SelectorVersion      int    `mapstructure:"selector_version"`
	OSINTEnabled         bool   `mapstructure:"osint_enabled"`
	ListChoice           string `mapstructure:"list_choice"`
	IncludeStandard      bool   `mapstructure:"include_standard" json:",omitempty"`
	CustomURL            string `mapstructure:"custom_url"`
	CustomURL6           string `mapstructure:"custom_url_ipv6"`
	CustomHash           string `mapstructure:"custom_hash"`
	CustomHash6          string `mapstructure:"custom_hash_ipv6"`
	CustomSHA256Sidecar  string `mapstructure:"custom_sha256_sidecar"`
	CustomSHA256Sidecar6 string `mapstructure:"custom_sha256_sidecar_ipv6"`
	UseSpamhaus          bool   `mapstructure:"use_spamhaus"`
}

type securityConfig struct {
	DetectionEnabled bool             `mapstructure:"detection_enabled"`
	Honeyports       []string         `mapstructure:"honeyports"`
	L2               l2Config         `mapstructure:"l2"`
	Compliance       complianceConfig `mapstructure:"compliance"`
}

type l2Config struct {
	EnableL2   bool `mapstructure:"enable_l2"`
	ARPProtect bool `mapstructure:"arp_protect"`
	LanMode    bool `mapstructure:"lan_mode"`
}

type complianceConfig struct {
	EnableWatchdog bool   `mapstructure:"enable_watchdog"`
	CheckInterval  string `mapstructure:"check_interval"`
}

type waapConfig struct {
	Enabled                 bool   `mapstructure:"enabled"`
	LogBridgeEnabled        bool   `mapstructure:"log_bridge_enabled"`
	TrustedSyslogProducers  string `mapstructure:"trusted_syslog_producers"`
	TrustedLogProducers     string `mapstructure:"trusted_log_producers"`
	EnforcementMode         string `mapstructure:"enforcement_mode"`
	BruteforceLogs          string `mapstructure:"bruteforce_logs"`
	BruteforceThreshold     int    `mapstructure:"bruteforce_threshold"`
	BruteforceWindowSeconds int    `mapstructure:"bruteforce_window_seconds"`
	ModsecLogs              string `mapstructure:"modsec_logs"`
}

type integrationsConfig struct {
	HA         haConfig         `mapstructure:"ha"`
	SIEM       siemConfig       `mapstructure:"siem"`
	Webhooks   webhooksConfig   `mapstructure:"webhooks"`
	BunkerWeb  bunkerWebConfig  `mapstructure:"bunkerweb"`
	Barracuda  BarracudaConfig  `mapstructure:"barracuda" json:",omitzero"`
	Cloudflare CloudflareConfig `mapstructure:"cloudflare" json:",omitzero"`
	Wazuh      wazuhConfig      `mapstructure:"wazuh"`
}

type haConfig struct {
	FirewalldInterfaces      string   `mapstructure:"firewalld_interfaces"`
	Enabled                  bool     `mapstructure:"enabled"`
	PeerIPs                  []string `mapstructure:"peer_ips"`
	PeerPort                 int      `mapstructure:"peer_port"`
	Token                    string   `mapstructure:"token"`
	V2Enabled                bool     `mapstructure:"v2_enabled"`
	ClusterID                string   `mapstructure:"cluster_id"`
	Epoch                    uint64   `mapstructure:"epoch"`
	NodeID                   string   `mapstructure:"node_id"`
	PeerID                   string   `mapstructure:"peer_id"`
	Role                     string   `mapstructure:"role"`
	V2SecretFile             string   `mapstructure:"v2_secret_file"`
	TLSCertFile              string   `mapstructure:"tls_cert_file"`
	TLSKeyFile               string   `mapstructure:"tls_key_file"`
	TLSCAFile                string   `mapstructure:"tls_ca_file"`
	PeerTLSName              string   `mapstructure:"peer_tls_name"`
	PeerCertSHA256           []string `mapstructure:"peer_cert_sha256"`
	StateFile                string   `mapstructure:"state_file"`
	TransactionFile          string   `mapstructure:"transaction_file"`
	HeartbeatIntervalSeconds int      `mapstructure:"heartbeat_interval_seconds"`
	HeartbeatTimeoutSeconds  int      `mapstructure:"heartbeat_timeout_seconds"`
	RequestTimeoutSeconds    int      `mapstructure:"request_timeout_seconds"`
}

type siemConfig struct {
	Enabled  bool   `mapstructure:"enabled"`
	IP       string `mapstructure:"ip"`
	Port     string `mapstructure:"port"`
	Protocol string `mapstructure:"protocol"`
	TLSCA    string `mapstructure:"tls_ca"`
}

type webhooksConfig struct {
	Enabled    bool   `mapstructure:"enabled"`
	DiscordURL string `mapstructure:"discord_url"`
	TeamsURL   string `mapstructure:"teams_url"`
	SlackURL   string `mapstructure:"slack_url"`
}

type bunkerWebConfig struct {
	Enabled      bool     `mapstructure:"enabled"`
	SchedulerIPs []string `mapstructure:"scheduler_ips"`
}

type wazuhConfig struct {
	InstallAgent bool   `mapstructure:"install_agent" json:",omitempty"`
	AgentVersion string `mapstructure:"agent_version" json:",omitempty"`
	Enabled      bool   `mapstructure:"enabled"`
	IP           string `mapstructure:"ip"`
	Name         string `mapstructure:"name"`
	Group        string `mapstructure:"group"`
	CommPort     string `mapstructure:"comm_port"`
	EnrollPort   string `mapstructure:"enroll_port"`
}

type userConfig struct {
	ProfileName string `mapstructure:"profile_name"`
}

var deprecatedKeys = map[string]string{ // #nosec G101 -- keys name retired credential settings but contain no credential values
	"integrations.saas.enabled": "network.saas.allow_monitors",
	"user.webtui_password":      "removed Web-TUI credential",
}

func LoadConfig() error {
	diagnostics, err := loadApprovedConfigDirectory(context.Background(), "/etc/syswarden/config", activationStateDirectory, 0)
	if err != nil {
		return err
	}
	for _, key := range diagnostics.DeprecatedKeys {
		log.Printf("[WARNING] Deprecated configuration key: %s", key)
	}
	for _, key := range diagnostics.UnknownKeys {
		log.Printf("[WARNING] Unknown configuration key: %s", key)
	}
	return nil
}

// FirewallBackendForMutation returns the validated runtime backend only when
// the core daemon may safely initialize its nftables mutation paths. The
// iptables value remains parseable for compatibility but is not operational.
func FirewallBackendForMutation() (string, error) {
	backend := strings.TrimSpace(viper.GetString("core.firewall_backend"))
	switch backend {
	case "keep", "nftables":
		return backend, nil
	case "iptables":
		return "", fmt.Errorf("iptables is accepted for configuration compatibility but refused for core firewall mutations")
	case "":
		return "", fmt.Errorf("core.firewall_backend is unavailable")
	default:
		return "", fmt.Errorf("unsupported core.firewall_backend %q", backend)
	}
}

// LoadConfigDirectory is the configuration inspection/test loader. Production
// core startup uses LoadConfig and its independently verified approval boundary.
func LoadConfigDirectory(configPath string) (Diagnostics, error) {
	return loadConfigDirectory(configPath, readSecureRegularFile)
}

func loadConfigDirectory(configPath string, readFile func(*os.Root, string, string) ([]byte, error)) (Diagnostics, error) {
	loadMu.Lock()
	defer loadMu.Unlock()
	loadedActivation = nil
	candidate, diagnostics, err := loadCandidate(configPath, readFile)
	if err != nil {
		return diagnostics, err
	}
	viper.Reset()
	target := viper.GetViper()
	configureEnvironment(target)
	if err := target.MergeConfigMap(candidate.AllSettings()); err != nil {
		return diagnostics, fmt.Errorf("publish validated runtime configuration: %w", err)
	}
	// Pin validated policy above environment bindings so later changes to
	// the process environment cannot override the preflight result.
	target.Set("operator_policy", candidate.Get("operator_policy"))
	if candidate.GetBool(wazuhInstallKey) {
		target.Set(wazuhEnabledKey, candidate.Get(wazuhEnabledKey))
	}
	target.Set("network.whitelist_ips", candidate.Get("network.whitelist_ips"))
	target.Set("network.blocklists.list_choice", candidate.Get("network.blocklists.list_choice"))
	target.Set("network.blocklists.selector_version", candidate.Get("network.blocklists.selector_version"))
	target.Set("network.blocklists.include_standard", candidate.Get("network.blocklists.include_standard"))
	for _, key := range customThreatListKeys {
		name := "network.blocklists." + key
		target.Set(name, candidate.Get(name))
	}
	return diagnostics, nil
}

func loadCandidate(configPath string, readFile func(*os.Root, string, string) ([]byte, error)) (*viper.Viper, Diagnostics, error) {
	return loadCandidateWithEnvironment(configPath, readFile, true)
}

func loadCandidateWithEnvironment(configPath string, readFile func(*os.Root, string, string) ([]byte, error), environment bool) (*viper.Viper, Diagnostics, error) {
	diagnostics := Diagnostics{}
	if !environment {
		if err := rejectActivationContractEnvironment(); err != nil {
			return nil, diagnostics, err
		}
	}
	if err := rejectOperatorPolicyEnvironment(); err != nil {
		return nil, diagnostics, err
	}
	root, err := openSecureDirectory(configPath)
	if err != nil {
		return nil, diagnostics, fmt.Errorf("open configuration root: %w", err)
	}
	defer func() { _ = root.Close() }()
	if err := verifyConfigurationReadBarrier(root, configPath); err != nil {
		return nil, diagnostics, err
	}
	candidate := viper.New()
	candidate.SetConfigType("toml")
	if environment {
		configureEnvironment(candidate)
	}
	setDefaults(candidate, configPath)
	observed := make(map[string]struct{})
	var profileInventory unconfiguredProfileInventory
	merge := func(relative string, content []byte) error {
		document, err := parseDocument(content, relative)
		if err != nil {
			return err
		}
		profileInventory.record(relative, document, content)
		flattenKeys("", document, observed)
		// Merge only the checked representation. Reading the input bytes again
		// here would restore settings discarded during migration.
		if err := candidate.MergeConfigMap(document); err != nil {
			return fmt.Errorf("merge %s: %w", relative, err)
		}
		return nil
	}
	if _, err := root.Lstat("config.toml"); err == nil {
		content, readErr := readFile(root, "config.toml", filepath.Join(configPath, "config.toml"))
		if readErr != nil {
			return nil, diagnostics, readErr
		}
		if err := merge("config.toml", content); err != nil {
			return nil, diagnostics, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, diagnostics, fmt.Errorf("inspect master configuration: %w", err)
	}
	modulesPath := filepath.Join(configPath, "modules")
	if info, err := root.Lstat("modules"); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return nil, diagnostics, fmt.Errorf("modules path %s is not a secure real directory", modulesPath)
		}
		modules, openErr := openSecureDirectory(modulesPath)
		if openErr != nil {
			return nil, diagnostics, openErr
		}
		defer func() { _ = modules.Close() }()
		directory, openErr := modules.Open(".")
		if openErr != nil {
			return nil, diagnostics, openErr
		}
		entries, readErr := directory.ReadDir(-1)
		_ = directory.Close()
		if readErr != nil {
			return nil, diagnostics, readErr
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if filepath.Ext(entry.Name()) != ".toml" {
				continue
			}
			content, readErr := readFile(modules, entry.Name(), filepath.Join(modulesPath, entry.Name()))
			if readErr != nil {
				return nil, diagnostics, readErr
			}
			if err := merge(filepath.ToSlash(filepath.Join("modules", entry.Name())), content); err != nil {
				return nil, diagnostics, err
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, diagnostics, fmt.Errorf("inspect modules directory: %w", err)
	}

	known := make(map[string]struct{})
	collectKnownKeys(reflect.TypeOf(runtimeConfig{}), "", known)
	for key := range observed {
		if replacement, deprecated := deprecatedKeys[key]; deprecated {
			diagnostics.DeprecatedKeys = append(diagnostics.DeprecatedKeys, key+" (use "+replacement+")")
			continue
		}
		if _, exists := known[key]; !exists {
			diagnostics.UnknownKeys = append(diagnostics.UnknownKeys, key)
		}
	}
	sort.Strings(diagnostics.UnknownKeys)
	sort.Strings(diagnostics.DeprecatedKeys)

	if err := profileInventory.validate(); err != nil {
		return nil, diagnostics, err
	}
	if environment {
		resolveSaaSAlias(candidate, observed)
	} else {
		resolveSaaSAliasFromTOML(candidate, observed)
	}
	if err := profileInventory.selector.resolve(candidate); err != nil {
		return nil, diagnostics, err
	}
	if err := resolveOptionalModules(candidate); err != nil {
		return nil, diagnostics, err
	}
	var typed runtimeConfig
	if err := candidate.Unmarshal(&typed); err != nil {
		return nil, diagnostics, fmt.Errorf("decode runtime configuration: %w", err)
	}
	if err := typed.Integrations.Cloudflare.validate(); err != nil {
		return nil, diagnostics, err
	}
	if err := typed.Integrations.Barracuda.validate(); err != nil {
		return nil, diagnostics, err
	}
	diagnostics.SchemaVersion = typed.SchemaVersion
	diagnostics.Historical = typed.SchemaVersion == 0
	if historicalHAState(&typed) {
		typed.Integrations.HA.Enabled = false
		typed.Integrations.BunkerWeb.Enabled = false
		candidate.Set("integrations.ha.enabled", false)
		candidate.Set("integrations.bunkerweb.enabled", false)
	}
	filteredWhitelistEntries, retiredWhitelistEntries := neutralizeRetiredUnspecifiedWhitelistEntries(typed.Network.WhitelistIPs)
	typed.Network.WhitelistIPs = filteredWhitelistEntries
	if len(retiredWhitelistEntries) != 0 {
		for _, entry := range retiredWhitelistEntries {
			diagnostics.DeprecatedKeys = append(
				diagnostics.DeprecatedKeys,
				fmt.Sprintf("network.whitelist_ips value %q (ignored; exact IGMP control traffic is handled internally)", entry),
			)
		}
		sort.Strings(diagnostics.DeprecatedKeys)
	}
	if err := validateRuntimeConfig(&typed); err != nil {
		return nil, diagnostics, err
	}
	// Freeze the strictly decoded security-sensitive representation above any
	// later environment lookup performed by Viper.
	candidate.Set("operator_policy", typed.OperatorPolicy)
	candidate.Set("network.whitelist_ips", typed.Network.WhitelistIPs)
	if err := verifyConfigurationReadBarrier(root, configPath); err != nil {
		return nil, diagnostics, err
	}
	return candidate, diagnostics, nil
}

func configureEnvironment(v *viper.Viper) {
	// Bind just the supported inspection schema. Wildcard lookup exposes
	// retired environment values even when no TOML field was published.
	v.SetEnvPrefix("SYSWARDEN")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	known := make(map[string]struct{})
	collectKnownKeys(reflect.TypeOf(runtimeConfig{}), "", known)
	for key := range known {
		if strings.HasPrefix(key, "integrations.cloudflare.") || strings.HasPrefix(key, "integrations.barracuda.") || key == wazuhInstallKey || key == wazuhVersionKey || key == "operator_policy" || strings.HasPrefix(key, "operator_policy.") {
			continue
		}
		_ = v.BindEnv(key)
	}
	_ = v.BindEnv("integrations.saas.enabled")
}

func setDefaults(v *viper.Viper, configPath string) {
	v.SetDefault("core.config_dir", filepath.Join(configPath, "modules"))
	v.SetDefault("core.enterprise_mode", true)
	v.SetDefault("core.log_level", "INFO")
	v.SetDefault("core.firewall_backend", "keep")
	v.SetDefault("network.whitelist_infra", true)
	v.SetDefault("network.blocklists.list_choice", ThreatListNone)
	v.SetDefault("network.geo.enabled", true)
	v.SetDefault("network.asn.enabled", true)
	v.SetDefault("network.wireguard.port", "51820")
	v.SetDefault("waap.bruteforce_logs", "auto")
	v.SetDefault("waap.enforcement_mode", "enforcing")
	v.SetDefault("waap.bruteforce_threshold", 5)
	v.SetDefault("waap.bruteforce_window_seconds", 60)
	v.SetDefault("security.compliance.check_interval", "24h")
	v.SetDefault("integrations.ha.peer_port", 62026)
	v.SetDefault("integrations.ha.state_file", "/var/lib/syswarden/ha/replication-v2.json")
	v.SetDefault("integrations.ha.transaction_file", "/var/lib/syswarden/ha/replication-v2.wal.json")
	v.SetDefault("integrations.ha.heartbeat_interval_seconds", 2)
	v.SetDefault("integrations.ha.heartbeat_timeout_seconds", 10)
	v.SetDefault("integrations.ha.request_timeout_seconds", 5)
	v.SetDefault("integrations.bunkerweb.enabled", false)
	v.SetDefault("integrations.barracuda.enabled", false)
	v.SetDefault("integrations.barracuda.mode", barracudaObserve)
	v.SetDefault("integrations.barracuda.max_ttl_seconds", barracudaMaxTTL)
	v.SetDefault("integrations.cloudflare.enabled", false)
	v.SetDefault("integrations.cloudflare.mode", cloudflareObserve)
	v.SetDefault("integrations.cloudflare.zone", "")
	v.SetDefault("integrations.cloudflare.hostname", "")
}

func resolveSaaSAlias(v *viper.Viper, observed map[string]struct{}) {
	_, canonicalFile := observed["network.saas.allow_monitors"]
	_, legacyFile := observed["integrations.saas.enabled"]
	_, canonicalEnv := os.LookupEnv("SYSWARDEN_NETWORK_SAAS_ALLOW_MONITORS")
	_, legacyEnv := os.LookupEnv("SYSWARDEN_INTEGRATIONS_SAAS_ENABLED")
	resolveSaaSAliasPresence(v, canonicalFile || canonicalEnv, legacyFile || legacyEnv)
}

func resolveSaaSAliasFromTOML(v *viper.Viper, observed map[string]struct{}) {
	_, canonical := observed["network.saas.allow_monitors"]
	_, legacy := observed["integrations.saas.enabled"]
	resolveSaaSAliasPresence(v, canonical, legacy)
}

func resolveSaaSAliasPresence(v *viper.Viper, canonical, legacy bool) {
	if canonical {
		v.Set("integrations.saas.enabled", v.GetBool("network.saas.allow_monitors"))
		return
	}
	if legacy {
		value := v.GetBool("integrations.saas.enabled")
		v.Set("network.saas.allow_monitors", value)
		v.Set("integrations.saas.enabled", value)
	}
}

func parseDocument(content []byte, relative string) (map[string]any, error) {
	var document map[string]any
	if err := toml.Unmarshal(content, &document); err != nil {
		// Input syntax errors can contain credentials or untrusted key names.
		var syntax *toml.DecodeError
		if errors.As(err, &syntax) {
			line, column := syntax.Position()
			return nil, fmt.Errorf("parse %s: invalid syntax at line %d, column %d", relative, line, column)
		}
		return nil, fmt.Errorf("parse %s: invalid syntax", relative)
	}
	if err := discardRetiredReporting(document); err != nil {
		return nil, err
	}
	if raw, present := document["schema_version"]; present {
		version, ok := raw.(int64)
		if !ok {
			return nil, fmt.Errorf("%s schema_version must be an integer", relative)
		}
		if version < 0 || version > CurrentSchemaVersion {
			return nil, fmt.Errorf("%s has unsupported schema_version %d", relative, version)
		}
	}
	if err := validateOptionalModuleDocument(relative, document); err != nil {
		return nil, err
	}
	if err := validateOperatorPolicyDocument(relative, document); err != nil {
		return nil, err
	}
	return document, nil
}

func openSecureDirectory(path string) (*os.Root, error) {
	info, err := os.Lstat(path) // #nosec G703 -- Read the selected directory entry without following its final link, then compare it to the opened root.
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("%s is not a secure real directory", path)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	opened, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	openedInfo, statErr := opened.Stat()
	_ = opened.Close()
	if statErr != nil || !os.SameFile(info, openedInfo) {
		_ = root.Close()
		return nil, fmt.Errorf("directory %s changed while opening", path)
	}
	return root, nil
}

func readSecureRegularFile(root *os.Root, name, display string) ([]byte, error) {
	if name == "" || filepath.Base(name) != name {
		return nil, fmt.Errorf("invalid configuration filename %q", name)
	}
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm()&0037 != 0 {
		return nil, fmt.Errorf("configuration file %s is not a secure regular file", display)
	}
	limitedOperatorModule := name == operatorPolicyModuleName
	if limitedOperatorModule && before.Size() > maximumOperatorPolicyModuleBytes {
		return nil, fmt.Errorf("configuration file %s exceeds the %d-byte limit", display, maximumOperatorPolicyModuleBytes)
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, fmt.Errorf("configuration file %s changed while opening", display)
	}
	if limitedOperatorModule && opened.Size() > maximumOperatorPolicyModuleBytes {
		return nil, fmt.Errorf("configuration file %s exceeds the %d-byte limit", display, maximumOperatorPolicyModuleBytes)
	}
	reader := io.Reader(file)
	if limitedOperatorModule {
		reader = io.LimitReader(file, maximumOperatorPolicyModuleBytes+1)
	}
	content, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if limitedOperatorModule && int64(len(content)) > maximumOperatorPolicyModuleBytes {
		return nil, fmt.Errorf("configuration file %s exceeds the %d-byte limit while reading", display, maximumOperatorPolicyModuleBytes)
	}
	openedAfter, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("configuration file %s changed while reading", display)
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(opened, openedAfter) || !os.SameFile(openedAfter, after) ||
		opened.Mode() != openedAfter.Mode() || openedAfter.Mode() != after.Mode() ||
		opened.Size() != openedAfter.Size() || openedAfter.Size() != after.Size() ||
		!opened.ModTime().Equal(openedAfter.ModTime()) || !openedAfter.ModTime().Equal(after.ModTime()) {
		return nil, fmt.Errorf("configuration file %s changed while reading", display)
	}
	if limitedOperatorModule && openedAfter.Size() > maximumOperatorPolicyModuleBytes {
		return nil, fmt.Errorf("configuration file %s exceeds the %d-byte limit while reading", display, maximumOperatorPolicyModuleBytes)
	}
	return content, nil
}

func validateRuntimeConfig(value *runtimeConfig) error {
	if value != nil && value.Network.PolicyMode == "lists" && (value.Network.WireGuard.Enabled || value.Security.L2.EnableL2 || value.Security.L2.ARPProtect || value.Network.Geo.Enabled || value.Network.ASN.Enabled || len(value.Security.Honeyports) != 0 || len(value.OperatorPolicy.Rules) != 0) {
		return fmt.Errorf("selected host firewall modules require explicit network.policy_mode = host or declared")
	}
	if value.SchemaVersion < 0 || value.SchemaVersion > CurrentSchemaVersion {
		return fmt.Errorf("unsupported schema_version %d", value.SchemaVersion)
	}
	if err := validateOperatorPolicy(value.OperatorPolicy); err != nil {
		return err
	}
	if err := ValidateDeclaredPolicy(value.Network.PolicyMode, value.OperatorPolicy); err != nil {
		return err
	}
	if value.Network.PolicyMode == DeclaredPolicyMode {
		var ha string
		if value.Integrations.HA.Enabled {
			ha = strconv.Itoa(value.Integrations.HA.PeerPort)
		}
		var honey []string
		if value.Security.L2.LanMode {
			honey = value.Security.Honeyports
		}
		if err := ValidateDeclaredServicePorts(value.OperatorPolicy, value.Core.SSHPort, ha, honey); err != nil {
			return err
		}
	}
	if !validAbsolutePath(value.Core.ConfigDir, false) {
		return fmt.Errorf("core.config_dir must be an absolute clean path")
	}
	if value.Core.LogLevel != "DEBUG" && value.Core.LogLevel != "INFO" && value.Core.LogLevel != "WARN" && value.Core.LogLevel != "ERROR" {
		return fmt.Errorf("invalid core.log_level %q", value.Core.LogLevel)
	}
	if value.Core.FirewallBackend != "nftables" && value.Core.FirewallBackend != "iptables" && value.Core.FirewallBackend != "keep" {
		return fmt.Errorf("invalid core.firewall_backend %q", value.Core.FirewallBackend)
	}
	if !validOptionalPort(value.Core.SSHPort) || !validOptionalPort(value.Network.WireGuard.Port) {
		return fmt.Errorf("invalid core or WireGuard port")
	}
	for _, prefix := range value.Network.LanSubnets {
		if !validCanonicalPrefix(prefix) {
			return fmt.Errorf("invalid LAN subnet %q", prefix)
		}
	}
	for _, entry := range value.Network.WhitelistIPs {
		if err := ValidateWhitelistEntry(entry); err != nil {
			return fmt.Errorf("invalid whitelist entry %q: %w", entry, err)
		}
	}
	for _, code := range append(append([]string{}, value.Network.Geo.Blocked...), value.Network.Geo.Allowed...) {
		if !validGeoIPCountryCode(code) {
			return fmt.Errorf("unsupported ISO 3166 alpha-2 country code %q", code)
		}
	}
	for _, asn := range append(append([]string{}, value.Network.ASN.Blocked...), value.Network.ASN.Allowed...) {
		if !validASN(asn) {
			return fmt.Errorf("invalid ASN %q", asn)
		}
	}
	if !validInterfaces(value.Network.Interfaces) {
		return fmt.Errorf("invalid network.interfaces")
	}
	if value.Network.WireGuard.Subnet != "" && !validCanonicalIPv4Prefix(value.Network.WireGuard.Subnet) {
		return fmt.Errorf("WireGuard subnet must be a canonical IPv4 prefix")
	}
	if value.Network.WireGuard.Enabled && (value.Network.WireGuard.Subnet == "" || value.Network.WireGuard.Port == "") {
		return fmt.Errorf("enabled WireGuard requires a subnet and port")
	}
	if value.Network.WireGuard.Enabled && value.Core.FirewallBackend != "nftables" {
		return fmt.Errorf("network.wireguard.enabled requires core.firewall_backend=nftables")
	}
	switch value.Network.Blocklists.ListChoice {
	case "", ThreatListStandard, ThreatListCustom, ThreatListNone:
	default:
		return fmt.Errorf("invalid blocklist choice")
	}
	for _, address := range []string{value.Network.Blocklists.CustomURL, value.Network.Blocklists.CustomURL6} {
		if address != "" && !validHTTPSURL(address) {
			return fmt.Errorf("invalid custom blocklist URL")
		}
	}
	for _, digest := range []string{value.Network.Blocklists.CustomHash, value.Network.Blocklists.CustomHash6} {
		if digest != "" && !validSHA256(digest) {
			return fmt.Errorf("invalid custom blocklist SHA-256")
		}
	}
	if err := validateBlocklistSources(value.Network.Blocklists); err != nil {
		return err
	}
	seenPorts := make(map[string]struct{}, len(value.Security.Honeyports))
	for _, port := range value.Security.Honeyports {
		if port == "" || !validOptionalPort(port) {
			return fmt.Errorf("invalid honeyport %q", port)
		}
		if _, duplicate := seenPorts[port]; duplicate {
			return fmt.Errorf("duplicate honeyport %q", port)
		}
		seenPorts[port] = struct{}{}
	}
	if value.Security.Compliance.CheckInterval != "" {
		if _, err := time.ParseDuration(value.Security.Compliance.CheckInterval); err != nil {
			return fmt.Errorf("invalid security.compliance.check_interval")
		}
	}
	if value.WAAP.EnforcementMode != "enforcing" && value.WAAP.EnforcementMode != "audit" {
		return fmt.Errorf("invalid WAAP enforcement mode")
	}
	if value.WAAP.BruteforceThreshold < 1 || value.WAAP.BruteforceWindowSeconds < 1 {
		return fmt.Errorf("invalid WAAP threshold or window")
	}
	if !validLogSetting(value.WAAP.BruteforceLogs, true) || !validLogSetting(value.WAAP.ModsecLogs, false) {
		return fmt.Errorf("invalid WAAP log path")
	}
	if _, err := ParseTrustedSyslogProducers(value.WAAP.TrustedSyslogProducers); err != nil {
		return fmt.Errorf("invalid waap.trusted_syslog_producers: %w", err)
	}
	if _, err := ParseTrustedLogProducers(value.WAAP.TrustedLogProducers); err != nil {
		return fmt.Errorf("invalid waap.trusted_log_producers: %w", err)
	}
	if !validInterfaces(value.Integrations.HA.FirewalldInterfaces) {
		return fmt.Errorf("invalid integrations.ha.firewalld_interfaces")
	}
	if value.Integrations.HA.PeerPort < 1 || value.Integrations.HA.PeerPort > 65535 {
		return fmt.Errorf("invalid HA peer port")
	}
	if value.Network.WireGuard.Enabled && value.Integrations.HA.Enabled && value.Core.SSHPort != "" {
		sshPort, _ := strconv.Atoi(value.Core.SSHPort)
		if sshPort == value.Integrations.HA.PeerPort {
			return fmt.Errorf("integrations.ha.peer_port must not equal core.ssh_port while WireGuard is enabled")
		}
	}
	for _, peer := range value.Integrations.HA.PeerIPs {
		if !validIPOrPrefix(peer) {
			return fmt.Errorf("invalid HA peer %q", peer)
		}
	}
	for _, scheduler := range value.Integrations.BunkerWeb.SchedulerIPs {
		if !validBoundedPeerPrefix(scheduler) {
			return fmt.Errorf("invalid BunkerWeb scheduler IP or CIDR %q", scheduler)
		}
	}
	if value.Integrations.HA.Enabled && (!validToken(value.Integrations.HA.Token) || len(value.Integrations.HA.PeerIPs) == 0) {
		return fmt.Errorf("enabled HA requires authenticated canonical peers")
	}
	if value.Integrations.HA.V2Enabled {
		if !value.Integrations.HA.Enabled || len(value.Integrations.HA.PeerIPs) != 1 ||
			!validHAV2ID(value.Integrations.HA.ClusterID) || value.Integrations.HA.Epoch == 0 ||
			!validHAV2ID(value.Integrations.HA.NodeID) || !validHAV2ID(value.Integrations.HA.PeerID) ||
			value.Integrations.HA.NodeID == value.Integrations.HA.PeerID ||
			(value.Integrations.HA.Role != "writer" && value.Integrations.HA.Role != "standby") ||
			!validHAV2AbsolutePath(value.Integrations.HA.V2SecretFile) || !validHAV2AbsolutePath(value.Integrations.HA.TLSCertFile) ||
			!validHAV2AbsolutePath(value.Integrations.HA.TLSKeyFile) || !validHAV2AbsolutePath(value.Integrations.HA.TLSCAFile) ||
			!validHAV2AbsolutePath(value.Integrations.HA.StateFile) || !validHAV2AbsolutePath(value.Integrations.HA.TransactionFile) ||
			value.Integrations.HA.StateFile == value.Integrations.HA.TransactionFile ||
			value.Integrations.HA.TransactionFile == value.Integrations.HA.StateFile+".anchor.json" ||
			value.Integrations.HA.TransactionFile == value.Integrations.HA.StateFile+".head.wal.json" ||
			value.Integrations.HA.TransactionFile == value.Integrations.HA.StateFile+".instance.lock" ||
			value.Integrations.HA.HeartbeatIntervalSeconds < 1 || value.Integrations.HA.HeartbeatIntervalSeconds > 60 ||
			value.Integrations.HA.HeartbeatTimeoutSeconds < value.Integrations.HA.HeartbeatIntervalSeconds*2 || value.Integrations.HA.HeartbeatTimeoutSeconds > 120 ||
			value.Integrations.HA.RequestTimeoutSeconds < 1 || value.Integrations.HA.RequestTimeoutSeconds > 30 ||
			value.Integrations.HA.PeerTLSName != value.Integrations.HA.PeerID || len(value.Integrations.HA.PeerCertSHA256) < 1 ||
			len(value.Integrations.HA.PeerCertSHA256) > 2 {
			return fmt.Errorf("HA v2 requires one cluster epoch, exactly two identified static nodes, one role, secure absolute state paths, and bounded transport timing")
		}
		fingerprints := make(map[string]struct{}, len(value.Integrations.HA.PeerCertSHA256))
		for _, digest := range value.Integrations.HA.PeerCertSHA256 {
			if len(digest) != 64 || digest != strings.ToLower(digest) || !validSHA256(digest) {
				return fmt.Errorf("HA v2 peer certificate fingerprint is invalid")
			}
			if _, duplicate := fingerprints[digest]; duplicate {
				return fmt.Errorf("HA v2 peer certificate fingerprints must be unique")
			}
			fingerprints[digest] = struct{}{}
		}
		peer, err := netip.ParseAddr(value.Integrations.HA.PeerIPs[0])
		if err != nil || peer.String() != value.Integrations.HA.PeerIPs[0] || peer.Is4In6() || peer.Zone() != "" || peer.IsUnspecified() || peer.IsMulticast() ||
			peer.IsLoopback() || peer.IsLinkLocalUnicast() {
			return fmt.Errorf("HA v2 requires one exact peer address")
		}
	}
	if value.Integrations.BunkerWeb.Enabled && !value.Integrations.HA.Enabled {
		return fmt.Errorf("BunkerWeb integration requires HA")
	}
	if value.Integrations.BunkerWeb.Enabled && value.Integrations.HA.V2Enabled && len(value.Integrations.BunkerWeb.SchedulerIPs) == 0 {
		return fmt.Errorf("HA v2 BunkerWeb integration requires integrations.bunkerweb.scheduler_ips")
	}
	wazuh := value.Integrations.Wazuh
	if err := validateWazuhAgentRequest(wazuh.Enabled, wazuh.InstallAgent, wazuh.AgentVersion); err != nil {
		return err
	}
	if wazuh.IP != "" {
		address, err := netip.ParseAddr(wazuh.IP)
		if err != nil || address.Zone() != "" || address.Is4In6() {
			return fmt.Errorf("invalid Wazuh IP")
		}
	}
	if !validOptionalPort(wazuh.CommPort) || !validOptionalPort(wazuh.EnrollPort) {
		return fmt.Errorf("invalid Wazuh port")
	}
	if wazuh.Enabled && (wazuh.IP == "" || wazuh.CommPort == "" || wazuh.EnrollPort == "") {
		return fmt.Errorf("enabled Wazuh configuration is incomplete")
	}
	if value.Integrations.SIEM.IP != "" {
		address, err := netip.ParseAddr(value.Integrations.SIEM.IP)
		if err != nil || address.Zone() != "" || address.Is4In6() {
			return fmt.Errorf("invalid SIEM IP")
		}
	}
	if !validOptionalPort(value.Integrations.SIEM.Port) ||
		value.Integrations.SIEM.Protocol != "" && value.Integrations.SIEM.Protocol != "tls" && value.Integrations.SIEM.Protocol != "tcp" && value.Integrations.SIEM.Protocol != "udp" {
		return fmt.Errorf("invalid SIEM port or protocol")
	}
	if value.Integrations.SIEM.TLSCA != "" && !validAbsolutePath(value.Integrations.SIEM.TLSCA, false) {
		return fmt.Errorf("invalid SIEM CA path")
	}
	if value.Integrations.SIEM.Enabled && (value.Integrations.SIEM.IP == "" || value.Integrations.SIEM.Port == "" || value.Integrations.SIEM.Protocol == "" ||
		value.Integrations.SIEM.Protocol == "tls" && value.Integrations.SIEM.TLSCA == "") {
		return fmt.Errorf("enabled SIEM configuration is incomplete")
	}
	webhooks := []string{value.Integrations.Webhooks.DiscordURL, value.Integrations.Webhooks.TeamsURL, value.Integrations.Webhooks.SlackURL}
	hasWebhook := false
	for _, address := range webhooks {
		if address == "" {
			continue
		}
		hasWebhook = true
		if !validHTTPSURL(address) {
			return fmt.Errorf("invalid webhook URL")
		}
	}
	if value.Integrations.Webhooks.Enabled && !hasWebhook {
		return fmt.Errorf("enabled webhooks require an HTTPS URL")
	}
	return nil
}

func validHAV2ID(value string) bool {
	if value == "" || len(value) > 64 || !((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= '0' && value[0] <= '9')) {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func validHAV2AbsolutePath(value string) bool {
	return filepath.IsAbs(value) && filepath.Clean(value) == value
}

func validGeoIPCountryCode(code string) bool {
	if len(code) != 2 ||
		(code[0] < 'A' || code[0] > 'Z') && (code[0] < 'a' || code[0] > 'z') ||
		(code[1] < 'A' || code[1] > 'Z') && (code[1] < 'a' || code[1] > 'z') {
		return false
	}
	normalized := strings.ToLower(code)
	index := sort.SearchStrings(supportedGeoIPCountryCodes, normalized)
	return index < len(supportedGeoIPCountryCodes) && supportedGeoIPCountryCodes[index] == normalized
}

func historicalHAState(value *runtimeConfig) bool {
	return value.Integrations.HA.Enabled && value.Integrations.HA.Token == "" &&
		len(value.Integrations.HA.PeerIPs) == 0 && !value.Integrations.BunkerWeb.Enabled
}

func validOptionalPort(value string) bool {
	if value == "" {
		return true
	}
	port, err := strconv.Atoi(value)
	return err == nil && port > 0 && port <= 65535
}

func validCanonicalPrefix(value string) bool {
	prefix, err := netip.ParsePrefix(value)
	return err == nil && prefix == prefix.Masked() && prefix.Addr().Zone() == "" && !prefix.Addr().Is4In6()
}

func validCanonicalIPv4Prefix(value string) bool {
	prefix, err := netip.ParsePrefix(value)
	return err == nil && prefix == prefix.Masked() && prefix.Addr().Is4() && !prefix.Addr().Is4In6()
}

func validIPOrPrefix(value string) bool {
	if address, err := netip.ParseAddr(value); err == nil {
		return address.Zone() == "" && !address.Is4In6()
	}
	return validCanonicalPrefix(value)
}

func validBoundedPeerPrefix(value string) bool {
	if value == "" || strings.TrimSpace(value) != value {
		return false
	}
	if address, err := netip.ParseAddr(value); err == nil {
		return address.String() == value && address.Zone() == "" && !address.Is4In6()
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix.String() != value || prefix != prefix.Masked() || prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() {
		return false
	}
	minimumBits := 64
	if prefix.Addr().Is4() {
		minimumBits = 24
	}
	return prefix.Bits() >= minimumBits
}

// ValidateWhitelistEntry applies the same bounded firewall-list policy used by
// the privileged CLI before a modular configuration is published. Private and
// documentation networks remain valid operator choices, while unspecified,
// loopback, link-local, multicast and other special-use space is rejected.
func ValidateWhitelistEntry(value string) error {
	if value == "" || strings.TrimSpace(value) != value {
		return fmt.Errorf("whitelist entry must not be empty or contain surrounding whitespace")
	}

	var prefix netip.Prefix
	isHost := false
	if address, err := netip.ParseAddr(value); err == nil {
		if !address.IsValid() || address.Is4In6() || address.Zone() != "" || address.String() != value {
			return fmt.Errorf("whitelist address is not canonical")
		}
		prefix = netip.PrefixFrom(address, address.BitLen())
		isHost = true
	} else {
		parsed, parseErr := netip.ParsePrefix(value)
		if parseErr != nil || !parsed.IsValid() || parsed.Addr().Is4In6() || parsed.Addr().Zone() != "" || parsed != parsed.Masked() || parsed.String() != value {
			return fmt.Errorf("whitelist entry is not a canonical IP or CIDR")
		}
		prefix = parsed
	}

	minimumBits := 64
	if prefix.Addr().Is4() {
		minimumBits = 24
	}
	if !isHost && prefix.Bits() < minimumBits {
		return fmt.Errorf("whitelist prefix is broader than the /%d minimum", minimumBits)
	}
	if !prefix.Addr().IsGlobalUnicast() || overlapsWhitelistSpecialUse(prefix) {
		return fmt.Errorf("whitelist entry is non-routable or special-use")
	}
	return nil
}

// IsRetiredUnspecifiedWhitelistEntry identifies the two historical spellings
// operators used to suppress the IGMP false positive. They are ignored during
// configuration loading and never become broad firewall or telemetry policy.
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

func overlapsWhitelistSpecialUse(prefix netip.Prefix) bool {
	for _, denied := range deniedWhitelistPrefixes {
		if prefix.Addr().BitLen() == denied.Addr().BitLen() &&
			(prefix.Contains(denied.Addr()) || denied.Contains(prefix.Addr())) {
			return true
		}
	}
	return false
}

func validASN(value string) bool {
	if strings.HasPrefix(value, "AS") || strings.HasPrefix(value, "as") {
		value = value[2:]
	}
	_, err := strconv.ParseUint(value, 10, 32)
	return value != "" && err == nil
}

func validInterfaces(value string) bool {
	if value == "" {
		return true
	}
	pattern := regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
	seen := make(map[string]struct{})
	for _, name := range strings.Split(value, ",") {
		if strings.TrimSpace(name) != name || !pattern.MatchString(name) {
			return false
		}
		if _, duplicate := seen[name]; duplicate {
			return false
		}
		seen[name] = struct{}{}
	}
	return true
}

func validHTTPSURL(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Fragment == ""
}

func validSHA256(value string) bool {
	if strings.HasPrefix(value, "sha256:") {
		value = value[7:]
		if value == "" {
			return false
		}
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func validLogSetting(value string, allowAuto bool) bool {
	if value == "" || allowAuto && value == "auto" {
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
	if value == "" || !filepath.IsAbs(value) || filepath.Clean(value) != value || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return false
	}
	for _, component := range strings.Split(filepath.ToSlash(value), "/") {
		if component == ".." {
			return false
		}
	}
	return allowGlob || !strings.ContainsAny(value, "*?[")
}

func validToken(value string) bool {
	return value != "" && len(value) <= 4096 && strings.IndexFunc(value, func(character rune) bool {
		return unicode.IsSpace(character) || unicode.IsControl(character)
	}) < 0
}

func flattenKeys(prefix string, document map[string]any, keys map[string]struct{}) {
	for name, value := range document {
		key := strings.ToLower(name)
		if prefix != "" {
			key = prefix + "." + key
		}
		if nested, ok := value.(map[string]any); ok {
			flattenKeys(key, nested, keys)
		} else {
			keys[key] = struct{}{}
		}
	}
}

func collectKnownKeys(value reflect.Type, prefix string, keys map[string]struct{}) {
	for index := 0; index < value.NumField(); index++ {
		field := value.Field(index)
		name := strings.Split(field.Tag.Get("mapstructure"), ",")[0]
		if name == "" || name == "-" {
			continue
		}
		key := name
		if prefix != "" {
			key = prefix + "." + name
		}
		if field.Type.Kind() == reflect.Struct {
			collectKnownKeys(field.Type, key, keys)
		} else {
			keys[strings.ToLower(key)] = struct{}{}
		}
	}
}
