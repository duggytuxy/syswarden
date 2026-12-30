package main

import (
	"encoding/json"
	"io"

	"syswarden-core/config"
	"syswarden-core/internal/cloudflare"

	"github.com/spf13/viper"
)

// Load and verify the binding before consuming any private input.
func reviewCloudflare(input io.Reader, output io.Writer, load, verify func() error) error {
	if err := load(); err != nil {
		return err
	}
	if err := verify(); err != nil {
		return err
	}
	scope := config.CloudflareConfig{
		Enabled:  viper.GetBool("integrations.cloudflare.enabled"),
		Mode:     viper.GetString("integrations.cloudflare.mode"),
		Zone:     viper.GetString("integrations.cloudflare.zone"),
		Hostname: viper.GetString("integrations.cloudflare.hostname"),
	}
	batch, err := cloudflare.Read(input, scope)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(batch.Summary())
}
