package config

import (
	"errors"
	"strings"
)

// discardRetiredReporting is a read-only compatibility boundary for historical
// TOML. Remove the complete retired table from each decoded source before it
// can enter diagnostics or Viper. Only the CLI can migrate the file on disk.
func discardRetiredReporting(document map[string]any) error {
	const retired = "abuseipdb"
	invalid := errors.New("invalid or ambiguous retired reporting configuration")
	separators := strings.NewReplacer("-", "_", ".", "_")
	var integrations map[string]any
	for key, raw := range document {
		// Quoted TOML keys can impersonate a dotted Viper path. Reject flat
		// aliases too, even if the input also supplies a canonical table.
		name := strings.ToLower(separators.Replace(key))
		alias := strings.TrimPrefix(name, "syswarden_")
		if alias == "enable_abuse" || alias == "abuse_api_key" ||
			alias == "integrations_"+retired || strings.HasPrefix(alias, "integrations_"+retired+"_") {
			return invalid
		}
		if name == "integrations" || strings.EqualFold(key, "integrations") {
			var ok bool
			if integrations, ok = raw.(map[string]any); !ok || key != "integrations" {
				return invalid
			}
		}
	}
	for key, raw := range integrations {
		name := strings.ToLower(separators.Replace(key))
		if name != retired && !strings.HasPrefix(name, retired+"_") {
			continue
		}
		table, ok := raw.(map[string]any)
		if !ok || key != retired {
			return invalid
		}
		for field, value := range table {
			switch field {
			case "enabled":
				if _, ok := value.(bool); !ok {
					return invalid
				}
			case "api_key":
				if _, ok := value.(string); !ok {
					return invalid
				}
			default:
				return invalid
			}
		}
		delete(integrations, key)
	}
	return nil
}
