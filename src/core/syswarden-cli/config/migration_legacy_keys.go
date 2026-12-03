package config

// These are the flat inputs consumed by the master and module generators.
// Constants in their templates and values synthesized during normalization
// have no operator provenance of their own.
var migrationLegacyFields = map[string]string{
	"SYSWARDEN_INSTALL_PROFILE":  "core.install_profile",
	"SYSWARDEN_ENTERPRISE_MODE":  "core.enterprise_mode",
	"SYSWARDEN_FIREWALL_BACKEND": "core.firewall_backend",
	"SYSWARDEN_HARDENING":        "core.hardening_enabled",
	"APPLY_CIS_L2_HARDENING":     "core.cis_l2_hardening",
	"SYSWARDEN_CIS_L2":           "core.cis_l2_hardening",
	"SYSWARDEN_SECURE_WIPE_CONF": "core.secure_wipe_conf",
	"SYSWARDEN_SSH_PORT":         "core.ssh_port",

	"SYSWARDEN_POLICY_MODE":           "network.policy_mode",
	"SYSWARDEN_INTERFACES":            "network.interfaces",
	"SYSWARDEN_WHITELIST_INFRA":       "network.whitelist_infra",
	"SYSWARDEN_WHITELIST_IPS":         "network.whitelist_ips",
	"SYSWARDEN_LAN_SUBNETS":           "network.lan_subnets",
	"SYSWARDEN_ENABLE_GEO":            "network.geo.enabled",
	"SYSWARDEN_GEO_CODES":             "network.geo.blocked_countries",
	"SYSWARDEN_GEO_ALLOWED":           "network.geo.allowed_countries",
	"SYSWARDEN_ENABLE_ASN":            "network.asn.enabled",
	"SYSWARDEN_ASN_LIST":              "network.asn.blocked_asns",
	"SYSWARDEN_ASN_ALLOWED":           "network.asn.allowed_asns",
	"SYSWARDEN_ALLOW_SAAS_MONITORS":   "network.saas.allow_monitors",
	"SYSWARDEN_ALLOW_MONITORS":        "network.saas.allow_monitors",
	"SYSWARDEN_LIST_CHOICE":           "network.blocklists.list_choice",
	"SYSWARDEN_LIST_SELECTOR_VERSION": "network.blocklists.selector_version",
	"SYSWARDEN_ENABLE_OSINT":          "network.blocklists.osint_enabled",
	"SYSWARDEN_CUSTOM_URL":            "network.blocklists.custom_url",
	"SYSWARDEN_CUSTOM_HASH":           "network.blocklists.custom_hash",
	"SYSWARDEN_CUSTOM_URL_IPV6":       "network.blocklists.custom_url_ipv6",
	"SYSWARDEN_CUSTOM_HASH_IPV6":      "network.blocklists.custom_hash_ipv6",
	"SYSWARDEN_USE_SPAMHAUS":          "network.blocklists.use_spamhaus",
	"SYSWARDEN_ENABLE_WG":             "network.wireguard.enabled",
	"SYSWARDEN_WG_PORT":               "network.wireguard.port",
	"SYSWARDEN_WG_SUBNET":             "network.wireguard.subnet",

	"SYSWARDEN_ENABLE_DETECTION": "security.detection_enabled",
	"SYSWARDEN_HONEYPORTS":       "security.honeyports",
	"SYSWARDEN_ENABLE_L2":        "security.l2.enable_l2",
	"SYSWARDEN_ARP_PROTECT":      "security.l2.arp_protect",
	"SYSWARDEN_LAN_MODE":         "security.l2.lan_mode",
	"SYSWARDEN_ENABLE_WATCHDOG":  "security.compliance.enable_watchdog",

	"SYSWARDEN_ENABLE_WAAP":           "waap.enabled",
	"SYSWARDEN_ENABLE_LOG_BRIDGE":     "waap.log_bridge_enabled",
	"SYSWARDEN_ENFORCEMENT_MODE":      "waap.enforcement_mode",
	"SYSWARDEN_BRUTEFORCE_LOGS":       "waap.bruteforce_logs",
	"SYSWARDEN_BRUTEFORCE_THRESHOLD":  "waap.bruteforce_threshold",
	"SYSWARDEN_BRUTEFORCE_WINDOW":     "waap.bruteforce_window_seconds",
	"SYSWARDEN_MODSEC_LOGS":           "waap.modsec_logs",
	"SYSWARDEN_TRUSTED_LOG_PRODUCERS": "waap.trusted_log_producers",

	"SYSWARDEN_HA_ENABLED":              "integrations.ha.enabled",
	"SYSWARDEN_HA_PEER_IP":              "integrations.ha.peer_ips",
	"SYSWARDEN_HA_PEER_PORT":            "integrations.ha.peer_port",
	"SYSWARDEN_HA_FIREWALLD_INTERFACES": "integrations.ha.firewalld_interfaces",
	"SYSWARDEN_HA_TOKEN":                "integrations.ha.token",
	"SYSWARDEN_SIEM_ENABLED":            "integrations.siem.enabled",
	"SYSWARDEN_SIEM_IP":                 "integrations.siem.ip",
	"SYSWARDEN_SIEM_PORT":               "integrations.siem.port",
	"SYSWARDEN_SIEM_PROTO":              "integrations.siem.protocol",
	"SYSWARDEN_SIEM_TLS_CA":             "integrations.siem.tls_ca",
	"SYSWARDEN_ENABLE_ABUSE":            "integrations.abuseipdb.enabled",
	"SYSWARDEN_ABUSE_API_KEY":           "integrations.abuseipdb.api_key",
	"SYSWARDEN_ENABLE_WEBHOOK":          "integrations.webhooks.enabled",
	"SYSWARDEN_WEBHOOK_URL_DISCORD":     "integrations.webhooks.discord_url",
	"SYSWARDEN_WEBHOOK_URL_TEAMS":       "integrations.webhooks.teams_url",
	"SYSWARDEN_WEBHOOK_URL_SLACK":       "integrations.webhooks.slack_url",
	"SYSWARDEN_BUNKERWEB_ENABLED":       "integrations.bunkerweb.enabled",
	"SYSWARDEN_ENABLE_WAZUH":            "integrations.wazuh.enabled",
	"SYSWARDEN_WAZUH_IP":                "integrations.wazuh.ip",
	"SYSWARDEN_WAZUH_NAME":              "integrations.wazuh.name",
	"SYSWARDEN_WAZUH_GROUP":             "integrations.wazuh.group",
	"SYSWARDEN_WAZUH_COMM_PORT":         "integrations.wazuh.comm_port",
	"SYSWARDEN_WAZUH_ENROLL_PORT":       "integrations.wazuh.enroll_port",
}

// migrationOperatorKeys receives the parsed source before historical defaults
// are normalized. Presence includes an explicitly empty or default-valued key.
func migrationOperatorKeys(raw map[string]string) map[string]bool {
	keys := make(map[string]bool)
	for key := range raw {
		if field, recognized := migrationLegacyFields[key]; recognized {
			keys[field] = true
		}
	}
	// Moving a choice without its interpretation can select a different feed.
	if keys["network.blocklists.list_choice"] || keys["network.blocklists.selector_version"] {
		keys["network.blocklists.list_choice"] = true
		keys["network.blocklists.selector_version"] = true
	}
	return keys
}
