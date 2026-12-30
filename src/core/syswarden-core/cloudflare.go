package main

import (
	"encoding/json"
	"errors"
	"io"

	"syswarden-core/config"
	"syswarden-core/internal/cloudflare"

	"github.com/spf13/viper"
)

type cloudflareApproval struct {
	scope      config.CloudflareConfig
	activation config.LoadedActivation
}

func (g observationGate) cloudflareApproval() (cloudflareApproval, error) {
	pin, err := g.activation()
	if err != nil {
		return cloudflareApproval{}, err
	}
	scope := config.CloudflareConfig{
		Enabled:  viper.GetBool("integrations.cloudflare.enabled"),
		Mode:     viper.GetString("integrations.cloudflare.mode"),
		Zone:     viper.GetString("integrations.cloudflare.zone"),
		Hostname: viper.GetString("integrations.cloudflare.hostname"),
	}
	if !scope.ObservationSelected() {
		return cloudflareApproval{}, errors.New("Cloudflare observation is not enabled")
	}
	return cloudflareApproval{scope: scope, activation: pin}, nil
}

func reviewCloudflare(input io.Reader, output io.Writer, g observationGate, compare bool) error {
	before, err := g.cloudflareApproval()
	if err != nil {
		return err
	}
	var result any
	if compare {
		report, err := cloudflare.Compare(input, before.scope)
		if err != nil {
			return err
		}
		result = report
	} else {
		batch, err := cloudflare.Read(input, before.scope)
		if err != nil {
			return err
		}
		result = batch.Summary()
	}
	if after, err := g.cloudflareApproval(); err != nil || after != before {
		return errors.New("Cloudflare approval changed during review")
	}
	return json.NewEncoder(output).Encode(result)
}
