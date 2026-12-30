package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

const cloudflareObserve = "observe"

// CloudflareConfig selects one offline scope. No setting provides a credential.
type CloudflareConfig struct {
	Enabled  bool   `mapstructure:"enabled"`
	Mode     string `mapstructure:"mode"`
	Zone     string `mapstructure:"zone"`
	Hostname string `mapstructure:"hostname"`
}

// IsZero preserves the activation encoding when the module is absent or dormant.
func (c CloudflareConfig) IsZero() bool {
	return !c.Enabled && (c.Mode == "" || c.Mode == cloudflareObserve) && c.Zone == "" && c.Hostname == ""
}

func cloudflareName(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, b := range label {
			if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return false
			}
		}
	}
	return true
}

func (c CloudflareConfig) validate() error {
	switch c.Mode {
	case "enforce":
		return errors.New("integrations.cloudflare.mode = \"enforce\" requires a verified IP decision source with expiry and withdrawal and is unavailable")
	case cloudflareObserve:
	default:
		return errors.New("integrations.cloudflare.mode must be the TOML string \"observe\"")
	}
	if !c.Enabled && c.Zone == "" && c.Hostname == "" {
		return nil
	}
	if !cloudflareName(c.Zone) || !cloudflareName(c.Hostname) ||
		(c.Hostname != c.Zone && !strings.HasSuffix(c.Hostname, "."+c.Zone)) {
		return errors.New("integrations.cloudflare requires a lower-case zone and an exact hostname in that zone")
	}
	return nil
}

// Validate each layer before Viper folds case, expands dots or coerces types.
// A later file may withdraw consent, but cannot redirect an earlier opt-in.
func validateCloudflareDocument(relative string, document map[string]any) error {
	const path = "integrations.cloudflare"
	for name := range document {
		key := strings.ToLower(name)
		if key == path || strings.HasPrefix(key, path+".") || key == "integrations" && name != key {
			return fmt.Errorf("%s requires canonical integration keys", relative)
		}
	}
	integrations, _ := document["integrations"].(map[string]any)
	for name := range integrations {
		if strings.HasPrefix(strings.ToLower(name), "cloudflare.") {
			return fmt.Errorf("%s requires canonical Cloudflare keys", relative)
		}
	}
	raw, present, err := canonicalModuleSelection(relative, document, path)
	if err != nil || !present {
		return err
	}
	fields, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%s integrations.cloudflare must be a TOML table", relative)
	}
	c := CloudflareConfig{Mode: cloudflareObserve}
	enabled, explicit := fields["enabled"].(bool)
	if !explicit {
		return fmt.Errorf("%s integrations.cloudflare requires an explicit TOML boolean enabled", relative)
	}
	c.Enabled = enabled
	for name, value := range fields {
		switch name {
		case "enabled":
			continue
		case "mode":
			c.Mode, ok = value.(string)
		case "zone":
			c.Zone, ok = value.(string)
		case "hostname":
			c.Hostname, ok = value.(string)
		default:
			return fmt.Errorf("%s contains an unsupported Cloudflare field", relative)
		}
		if !ok {
			return fmt.Errorf("%s integrations.cloudflare.%s must be a TOML string", relative, name)
		}
	}
	if c.Enabled && fields["mode"] == nil {
		return fmt.Errorf("%s integrations.cloudflare requires explicit mode and scope in the same file", relative)
	}
	if err := c.validate(); err != nil {
		return fmt.Errorf("%s: %w", relative, err)
	}
	return nil
}

func rejectCloudflareEnvironment() error {
	const prefix = "SYSWARDEN_INTEGRATIONS_CLOUDFLARE"
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if name == prefix || strings.HasPrefix(name, prefix+"_") {
			return errors.New("integrations.cloudflare requires TOML without environment overrides")
		}
	}
	return nil
}

// ObservationSelected requires an enabled module with a complete scope.
func (c CloudflareConfig) ObservationSelected() bool {
	return c.Enabled && c.validate() == nil
}
