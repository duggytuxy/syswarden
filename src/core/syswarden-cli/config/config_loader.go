package config

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syswarden-cli/pkg/sshselection"

	"github.com/spf13/viper"
)

type modularConfigSource struct {
	relative string
	path     string
	content  []byte
	identity *secureFileIdentity
}

// ParseConfig is the entrypoint for loading configuration. A real directory is
// treated as a modular TOML root, a symbolic link is rejected explicitly, and
// any other path is parsed as the deprecated flat syswarden-auto.conf format.
func ParseConfig(configPath string) error {
	return parseConfig(configPath, true)
}

// ParseConfigForInspection validates the same legacy or modular policy without
// persisting historical compatibility normalization. It replaces only this
// process's validated snapshot; it does not activate policy or repair files.
func ParseConfigForInspection(configPath string) error {
	return parseConfig(configPath, false)
}

func parseConfig(configPath string, persistCompatibility bool) error {
	if info, err := os.Lstat(configPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			err := fmt.Errorf("configuration path %s is a symbolic link", configPath)
			recordConfigLoadFailure(configPath, err)
			return err
		}
		if info.IsDir() {
			if err := loadModularConfigWithPersistence(configPath, persistCompatibility); err != nil {
				return err
			}
			return nil
		}
	}

	if err := loadOldConfigWithPersistence(configPath, persistCompatibility); err != nil {
		return err
	}
	log.Println("[WARNING] Using old flat configuration format (deprecated)")
	log.Println("Please run 'syswarden migrate-config' to migrate to the new modular TOML format.")
	return nil
}

func loadModularConfig(configDir string) error {
	return loadModularConfigWithPersistence(configDir, true)
}

func loadModularConfigWithPersistence(configDir string, persistCompatibility bool) (loadErr error) {
	configLoadMu.Lock()
	defer configLoadMu.Unlock()
	defer func() {
		if loadErr != nil {
			recordConfigLoadFailure(configDir, loadErr)
		}
	}()
	if err := sshselection.RejectEnvironment(); err != nil {
		return err
	}
	if err := rejectOperatorPolicyEnvironment(); err != nil {
		return err
	}

	configRoot, err := openConfigDirectory(configDir, false, 0)
	if err != nil {
		return fmt.Errorf("open modular config directory: %w", err)
	}
	defer func() { _ = configRoot.Close() }()
	if err := rejectMigrationInProgress(configDir); err != nil {
		return err
	}

	// An interrupted exchange can leave the old credential beside a clean
	// active file. Keep read-only inspection available for recovery, but
	// refuse normalization and ordinary reload while a stage is unresolved.
	if persistCompatibility {
		if err := refuseRetainedReportingStages(configDir); err != nil {
			return err
		}
	}

	v := viper.New()
	v.SetConfigType("toml")
	v.AutomaticEnv()
	v.SetEnvPrefix("SYSWARDEN")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	_ = v.BindEnv("network.whitelist_ips")
	_ = v.BindEnv("network.saas.allow_monitors")
	_ = v.BindEnv("integrations.saas.enabled")

	setDefaults(v, configDir)
	var sources []modularConfigSource
	var profileInventory unconfiguredProfileInventory
	observed := make(map[string]struct{})

	// Load master config
	masterConfig := filepath.Join(configDir, "config.toml")
	if _, err := configRoot.Lstat("config.toml"); err == nil {
		content, identity, readErr := readSecureRegularFileIdentity(configRoot, "config.toml", masterConfig)
		if readErr != nil {
			return readErr
		}
		document, err := parseTOMLDocument(content, "config.toml")
		if err != nil {
			return err
		}
		profileInventory.record("config.toml", document, content)
		flattenTOMLKeys("", document, observed)
		if err := v.MergeConfigMap(document); err != nil {
			return fmt.Errorf("failed to load master config: %w", err)
		}
		sources = append(sources, modularConfigSource{relative: "config.toml", path: masterConfig, content: content, identity: identity})
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect master config: %w", err)
	}

	// Load modules in priority order
	modulesDir := filepath.Join(configDir, "modules")
	var modulesInfo os.FileInfo
	if info, err := configRoot.Lstat("modules"); err == nil {
		modulesInfo = info
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("modules path %s is not a real directory", modulesDir)
		}
		modulesRoot, err := openConfigDirectory(modulesDir, false, 0)
		if err != nil {
			return fmt.Errorf("open modules directory: %w", err)
		}
		defer func() { _ = modulesRoot.Close() }()
		directory, err := modulesRoot.Open(".")
		if err != nil {
			return fmt.Errorf("open modules directory for listing: %w", err)
		}
		entries, err := directory.ReadDir(-1)
		_ = directory.Close()
		if err != nil {
			return fmt.Errorf("list modules directory: %w", err)
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})
		for _, entry := range entries {
			if filepath.Ext(entry.Name()) != ".toml" {
				continue
			}
			file := filepath.Join(modulesDir, entry.Name())
			content, identity, readErr := readSecureRegularFileIdentity(modulesRoot, entry.Name(), file)
			if readErr != nil {
				return readErr
			}
			document, err := parseTOMLDocument(content, filepath.ToSlash(filepath.Join("modules", entry.Name())))
			if err != nil {
				return err
			}
			profileInventory.record(filepath.ToSlash(filepath.Join("modules", entry.Name())), document, content)
			flattenTOMLKeys("", document, observed)
			if err := v.MergeConfigMap(document); err != nil {
				return fmt.Errorf("failed to load module %s: %w", file, err)
			}
			sources = append(sources, modularConfigSource{
				relative: filepath.ToSlash(filepath.Join("modules", entry.Name())),
				path:     file,
				content:  content,
				identity: identity,
			})
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect modules directory: %w", err)
	}
	if err := profileInventory.validate(); err != nil {
		return err
	}
	resolveModularSaaSAlias(v, observed)

	if err := profileInventory.selector.resolve(v); err != nil {
		return err
	}
	if err := resolveOptionalModules(v); err != nil {
		return err
	}
	var modConfig ModularConfig
	if err := v.Unmarshal(&modConfig); err != nil {
		return fmt.Errorf("failed to unmarshal config: %w", err)
	}
	retiredWhitelistEntries := neutralizeRetiredUnspecifiedWhitelistConfig(&modConfig)
	if len(retiredWhitelistEntries) != 0 {
		v.Set("network.whitelist_ips", modConfig.Network.WhitelistIPs)
	}
	if err := normalizeHistoricalModularHA(&modConfig, sources, persistCompatibility); err != nil {
		return err
	}

	if err := validateConfig(&modConfig); err != nil {
		return err
	}

	candidate := mapModularToLegacy(&modConfig)
	if len(candidate.OperatorPolicy.Rules) != 0 {
		// Keep identities from the actual merge. Recapturing the directory
		// here could bind old policy to a newer set of reservations.
		rootInfo, err := rootDirectoryInfo(configRoot)
		if err != nil {
			return err
		}
		inputs := &mergedConfigSnapshot{configRootInfo: rootInfo, modulesRootInfo: modulesInfo,
			modules: make(map[string]*secureFileIdentity)}
		for _, source := range sources {
			if source.relative == "config.toml" {
				inputs.master = source.identity
				continue
			}
			name := filepath.Base(source.relative)
			inputs.moduleNames = append(inputs.moduleNames, name)
			if name == userModuleName {
				inputs.user = source.identity
			} else {
				inputs.modules[name] = source.identity
			}
		}
		if inputs.user == nil {
			return fmt.Errorf("non-empty operator policy has no validated %s source", operatorPolicyModulePath)
		}
		modulesDir, err := filepath.Abs(filepath.Join(configDir, "modules"))
		if err != nil {
			return fmt.Errorf("resolve operator policy source directory: %w", err)
		}
		candidate.bindOperatorPolicySource(modulesDir, inputs.user, inputs)
	}
	logRetiredUnspecifiedWhitelistEntries(retiredWhitelistEntries)
	if err := RefusePendingModuleEdit(configDir); err != nil {
		return err
	}
	if persistCompatibility {
		if err := refuseRetainedReportingStages(configDir); err != nil {
			return err
		}
	}
	commitGlobalConfig(candidate, configDir)
	return nil
}

func logRetiredUnspecifiedWhitelistEntries(entries []string) {
	for _, entry := range entries {
		log.Printf(
			"[WARNING] Ignoring deprecated network.whitelist_ips entry %q; exact IGMP control traffic is handled internally",
			entry,
		)
	}
}

func setDefaults(v *viper.Viper, configDir string) {
	v.SetDefault("core.config_dir", filepath.Join(configDir, "modules"))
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

func resolveModularSaaSAlias(v *viper.Viper, observed map[string]struct{}) {
	_, officialFile := observed["network.saas.allow_monitors"]
	_, legacyFile := observed["integrations.saas.enabled"]
	_, officialEnv := os.LookupEnv("SYSWARDEN_NETWORK_SAAS_ALLOW_MONITORS")
	_, legacyEnv := os.LookupEnv("SYSWARDEN_INTEGRATIONS_SAAS_ENABLED")
	resolveModularSaaSAliasPresence(v, officialFile || officialEnv, legacyFile || legacyEnv)
}

// Preview and editor validation merge TOML only. Environment presence must not
// cause an absent official key to override an explicit deprecated TOML alias.
// The caller supplies a Viper instance without automatic environment overlays.
func resolveModularSaaSAliasFromTOML(v *viper.Viper, observed map[string]struct{}) {
	_, official := observed["network.saas.allow_monitors"]
	_, legacy := observed["integrations.saas.enabled"]
	resolveModularSaaSAliasPresence(v, official, legacy)
}

func resolveModularSaaSAliasPresence(v *viper.Viper, official, legacy bool) {
	if official {
		v.Set("network.saas.allow_monitors", v.GetBool("network.saas.allow_monitors"))
		return
	}
	if legacy {
		v.Set("network.saas.allow_monitors", v.GetBool("integrations.saas.enabled"))
		return
	}
	v.Set("network.saas.allow_monitors", false)
}

// mapToGlobalConfig maps the new modular struct back to the legacy flat struct
// to ensure zero-breakage across the CLI commands.
func mapToGlobalConfig(m *ModularConfig) {
	commitGlobalConfig(mapModularToLegacy(m), "in-memory modular configuration")
}

func mapModularToLegacy(m *ModularConfig) *Config {
	normalized := *m
	neutralizeRetiredUnspecifiedWhitelistConfig(&normalized)
	m = &normalized
	candidate := NewFailSafeConfig()

	candidate.FirewallPolicyMode = m.Network.PolicyMode
	candidate.InstallProfile = m.Core.InstallProfile
	candidate.OSINTEnabled = m.Network.Blocklists.OSINTEnabled
	candidate.WAAPEnabled = m.WAAP.Enabled
	candidate.LogBridgeEnabled = m.WAAP.LogBridgeEnabled
	candidate.DetectionEnabled = m.Security.DetectionEnabled
	candidate.EnterpriseMode = m.Core.EnterpriseMode
	candidate.EnforcementMode = m.WAAP.EnforcementMode
	candidate.SSHPort = m.Core.SSHPort
	candidate.FirewallBackend = m.Core.FirewallBackend
	candidate.Interfaces = m.Network.Interfaces
	candidate.WhitelistInfra = m.Network.WhitelistInfra
	candidate.WhitelistIPs = strings.Join(m.Network.WhitelistIPs, " ")
	candidate.EnableWG = m.Network.Wireguard.Enabled
	candidate.WGPort = m.Network.Wireguard.Port
	candidate.WGSubnet = m.Network.Wireguard.Subnet
	candidate.ModsecLogs = m.WAAP.ModsecLogs
	candidate.TrustedSyslogProducers = m.WAAP.TrustedSyslogProducers
	candidate.TrustedLogProducers = m.WAAP.TrustedLogProducers
	candidate.BruteforceLogs = m.WAAP.BruteforceLogs
	candidate.BruteforceThreshold = strconv.Itoa(m.WAAP.BruteforceThreshold)
	candidate.BruteforceWindow = strconv.Itoa(m.WAAP.BruteforceWindowSeconds) + "s"
	candidate.HoneyPorts = strings.Join(m.Security.Honeyports, " ")
	candidate.Hardening = m.Core.Hardening
	candidate.CISL2Hardening = m.Core.CISL2Hardening
	candidate.ListChoice = m.Network.Blocklists.ListChoice
	candidate.IncludeStandard = m.Network.Blocklists.IncludeStandard
	candidate.CustomURL = m.Network.Blocklists.CustomURL
	candidate.CustomURLIPv6 = m.Network.Blocklists.CustomURL6
	candidate.CustomHash = m.Network.Blocklists.CustomHash
	candidate.CustomHashIPv6 = m.Network.Blocklists.CustomHash6
	candidate.CustomSHA256Sidecar = m.Network.Blocklists.CustomSHA256Sidecar
	candidate.CustomSHA256SidecarIPv6 = m.Network.Blocklists.CustomSHA256Sidecar6
	candidate.UseSpamhaus = m.Network.Blocklists.UseSpamhaus
	candidate.AllowSaaSMonitors = m.Network.Saas.AllowMonitors
	candidate.EnableGeo = m.Network.Geo.Enabled
	candidate.GeoCodes = strings.Join(m.Network.Geo.BlockedCountries, " ")
	candidate.GeoAllowed = strings.Join(m.Network.Geo.AllowedCountries, " ")
	candidate.EnableASN = m.Network.ASN.Enabled
	candidate.ASNList = strings.Join(m.Network.ASN.BlockedASNs, " ")
	candidate.ASNAllowed = strings.Join(m.Network.ASN.AllowedASNs, " ")

	// Map Integrations
	candidate.HAEnabled = m.Integrations.HA.Enabled
	candidate.HAToken = m.Integrations.HA.Token
	candidate.HAPeerIP = strings.Join(m.Integrations.HA.PeerIPs, " ")
	candidate.HAPeerPort = strconv.Itoa(m.Integrations.HA.PeerPort)
	candidate.HAFirewalldInterfaces = m.Integrations.HA.FirewalldInterfaces
	candidate.HAV2Enabled = m.Integrations.HA.V2Enabled
	candidate.HAClusterID = m.Integrations.HA.ClusterID
	candidate.HAEpoch = m.Integrations.HA.Epoch
	candidate.HANodeID = m.Integrations.HA.NodeID
	candidate.HAPeerID = m.Integrations.HA.PeerID
	candidate.HARole = m.Integrations.HA.Role
	candidate.HAV2SecretFile = m.Integrations.HA.V2SecretFile
	candidate.HATLSCertFile = m.Integrations.HA.TLSCertFile
	candidate.HATLSKeyFile = m.Integrations.HA.TLSKeyFile
	candidate.HATLSCAFile = m.Integrations.HA.TLSCAFile
	candidate.HAPeerTLSName = m.Integrations.HA.PeerTLSName
	candidate.HAPeerCertSHA256 = append([]string(nil), m.Integrations.HA.PeerCertSHA256...)
	candidate.HAStateFile = m.Integrations.HA.StateFile
	candidate.HATransactionFile = m.Integrations.HA.TransactionFile
	candidate.HAHeartbeatIntervalSeconds = m.Integrations.HA.HeartbeatIntervalSeconds
	candidate.HAHeartbeatTimeoutSeconds = m.Integrations.HA.HeartbeatTimeoutSeconds
	candidate.HARequestTimeoutSeconds = m.Integrations.HA.RequestTimeoutSeconds

	candidate.SiemEnabled = m.Integrations.SIEM.Enabled
	candidate.SiemIP = m.Integrations.SIEM.IP
	candidate.SiemPort = m.Integrations.SIEM.Port
	candidate.SiemProto = m.Integrations.SIEM.Protocol
	candidate.SiemTLSCA = m.Integrations.SIEM.TLSCA

	candidate.EnableWebhook = m.Integrations.Webhooks.Enabled
	candidate.WebhookURLDiscord = m.Integrations.Webhooks.DiscordURL
	candidate.WebhookURLSlack = m.Integrations.Webhooks.SlackURL
	candidate.WebhookURLTeams = m.Integrations.Webhooks.TeamsURL
	candidate.BunkerWebEnabled = m.Integrations.BunkerWeb.Enabled
	candidate.Barracuda = m.Integrations.Barracuda
	candidate.Cloudflare = m.Integrations.Cloudflare

	candidate.EnableWazuh = m.Integrations.Wazuh.Enabled
	candidate.WazuhInstallAgent = m.Integrations.Wazuh.InstallAgent
	candidate.WazuhAgentVersion = m.Integrations.Wazuh.AgentVersion
	candidate.WazuhIP = m.Integrations.Wazuh.IP
	candidate.WazuhName = m.Integrations.Wazuh.Name
	candidate.WazuhGroup = m.Integrations.Wazuh.Group
	candidate.WazuhCommPort = m.Integrations.Wazuh.CommPort
	candidate.WazuhEnrollPort = m.Integrations.Wazuh.EnrollPort

	candidate.SecureWipeConf = m.Core.SecureWipeConf
	candidate.EnableL2 = m.Security.L2.EnableL2
	candidate.ArpProtect = m.Security.L2.ARPProtect
	candidate.LANMode = m.Security.L2.LanMode
	candidate.LANSubnets = strings.Join(m.Network.LanSubnets, " ")
	candidate.OperatorPolicy = cloneOperatorPolicy(m.OperatorPolicy)
	return candidate
}
