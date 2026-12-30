package config

import "fmt"

// ModulePlan contains selection flags only. It never includes endpoint names,
// addresses, credentials, tokens, source bytes or claims of runtime acceptance.
func ModulePlan(c *Config) []string {
	if c == nil {
		return nil
	}
	profile := c.InstallProfile
	if profile == "" {
		profile = "historical (preserved)"
	}
	lines := []string{"Installation profile: " + profile, "Firewall policy: " + c.FirewallPolicyMode}
	switch c.ListChoice {
	case ThreatListStandard:
		lines = append(lines, "Threat list choice: 1 (Standard Data-Shield)")
	case ThreatListCustom:
		lines = append(lines, "Threat list choice: 2 (Custom feeds)")
		if c.IncludeStandard {
			lines = append(lines, "Standard Data-Shield IPv4 mirror quorum is also required.")
			if c.LANMode {
				lines = append(lines, "LAN mode suppresses downloads and scheduled refresh for both sources.")
			}
		}
	case ThreatListNone:
		lines = append(lines, "Threat list choice: 3 (No lists)")
	}
	if c.OSINTEnabled {
		lines = append(lines, "The legacy OSINT supplement is inactive.")
	}
	for _, entry := range []struct {
		name    string
		enabled bool
	}{
		{"Feed refresh", FeedRefreshSelected(c)},
		{"WAAP", c.WAAPEnabled}, {"WAF log bridge", c.LogBridgeEnabled},
		{"Local detection", c.DetectionEnabled}, {"GeoIP", c.EnableGeo}, {"ASN", c.EnableASN},
		{"Layer 2 detection", c.EnableL2}, {"ARP protection", c.ArpProtect}, {"WireGuard", c.EnableWG},
		{"HA", c.HAEnabled}, {"BunkerWeb integration", c.BunkerWebEnabled}, {"SaaS allowlists", c.AllowSaaSMonitors},
		{"Barracuda observation", c.Barracuda.Enabled},
		{"Cloudflare observation", c.Cloudflare.Enabled},
		{"SIEM", c.SiemEnabled}, {"Wazuh", c.EnableWazuh}, {"Webhooks", c.EnableWebhook},
	} {
		lines = append(lines, fmt.Sprintf("%s selected: %t", entry.name, entry.enabled))
	}
	if c.WazuhInstallAgent {
		lines = append(lines, "Requested wazuh-agent "+ApprovedWazuhAgentVersion+" installation requires syswarden config install-wazuh-agent.")
	}
	return append(lines, "SSH, CIS and OS policy: preserved by install/reload; selection is not migration approval.")
}
