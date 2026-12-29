package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	barracudaObserve = "observe"
	barracudaMaxTTL  = 2592000
)

// BarracudaConfig selects observation only. It grants no receiver or writer authority.
type BarracudaConfig struct {
	Enabled       bool   `mapstructure:"enabled"`
	Mode          string `mapstructure:"mode"`
	MaxTTLSeconds int    `mapstructure:"max_ttl_seconds"`
}

// IsZero keeps the private activation encoding unchanged for installations
// without this module. The digest independently binds every TOML source byte.
func (c BarracudaConfig) IsZero() bool {
	return !c.Enabled && (c.Mode == "" || c.Mode == barracudaObserve) &&
		(c.MaxTTLSeconds == 0 || c.MaxTTLSeconds == barracudaMaxTTL)
}

func (c BarracudaConfig) validate() error {
	switch c.Mode {
	case "enforce":
		return errors.New("integrations.barracuda.mode = \"enforce\" is unavailable, only observation is supported")
	case barracudaObserve:
	default:
		return errors.New("integrations.barracuda.mode must be the TOML string \"observe\"")
	}
	if c.MaxTTLSeconds < 1 || c.MaxTTLSeconds > barracudaMaxTTL {
		return fmt.Errorf("integrations.barracuda.max_ttl_seconds must be a TOML integer from 1 to %d", barracudaMaxTTL)
	}
	return nil
}

// Validate each document before Viper folds case, interprets quoted dots
// or coerces scalar types. An earlier template must never supply consent
// or a mode for an incomplete opt-in in a later override.
func validateBarracudaDocument(relative string, document map[string]any) error {
	const path = "integrations.barracuda"
	for name := range document {
		lower := strings.ToLower(name)
		if lower == path || strings.HasPrefix(lower, path+".") {
			return fmt.Errorf("%s requires canonical Barracuda TOML keys", relative)
		}
	}
	integrations, _ := document["integrations"].(map[string]any)
	for name := range integrations {
		if strings.HasPrefix(strings.ToLower(name), "barracuda.") {
			return fmt.Errorf("%s requires canonical Barracuda TOML keys", relative)
		}
	}
	raw, present, err := canonicalModuleSelection(relative, document, path)
	if err != nil || !present {
		return err
	}
	fields, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%s integrations.barracuda must be a TOML table", relative)
	}
	c := BarracudaConfig{Mode: barracudaObserve, MaxTTLSeconds: barracudaMaxTTL}
	for name, value := range fields {
		switch name {
		case "enabled":
			c.Enabled, ok = value.(bool)
			if !ok {
				return fmt.Errorf("%s integrations.barracuda.enabled must be a TOML boolean", relative)
			}
		case "mode":
			c.Mode, _ = value.(string)
		case "max_ttl_seconds":
			seconds, _ := value.(int64)
			c.MaxTTLSeconds = int(seconds)
		default:
			return fmt.Errorf("%s contains an unsupported integrations.barracuda setting", relative)
		}
	}
	if c.Enabled && fields["mode"] == nil {
		return fmt.Errorf("%s integrations.barracuda.enabled requires explicit mode = \"observe\" in the same file", relative)
	}
	if err := c.validate(); err != nil {
		return fmt.Errorf("%s: %w", relative, err)
	}
	return nil
}

func rejectBarracudaEnvironment() error {
	const prefix = "SYSWARDEN_INTEGRATIONS_BARRACUDA"
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if name == "SYSWARDEN_INTEGRATIONS" || name == prefix || strings.HasPrefix(name, prefix+"_") {
			return errors.New("integrations.barracuda requires TOML without environment overrides")
		}
	}
	return nil
}
