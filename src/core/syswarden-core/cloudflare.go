package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"syswarden-core/config"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/cloudflare"

	"github.com/spf13/viper"
)

const (
	cloudflareObserve = "--v5-cloudflare-observe"
	cloudflareCompare = "--v5-cloudflare-compare"
	cloudflareChains  = "--v5-cloudflare-chains"
	cloudflareReplay  = "--v5-cloudflare-replay"
	cloudflareChanges = "--v5-cloudflare-changes"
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

func reviewCloudflare(input io.Reader, output io.Writer, g observationGate, command string) error {
	before, err := g.cloudflareApproval()
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := buildCloudflareReport(input, &buf, before.scope, command); err != nil {
		return err
	}
	if after, err := g.cloudflareApproval(); err != nil || after != before {
		return errors.New("Cloudflare approval changed during review")
	}
	_, err = buf.WriteTo(output)
	return err
}

func buildCloudflareReport(input io.Reader, output *bytes.Buffer, scope config.CloudflareConfig, command string) error {
	switch command {
	case cloudflareObserve:
		batch, err := cloudflare.Read(input, scope)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(batch.Summary())
	case cloudflareCompare:
		report, err := cloudflare.Compare(input, scope)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(report)
	case cloudflareChanges:
		changes, err := cloudflare.Changes(input, scope)
		if err != nil {
			return err
		}
		data, err := v5.EncodeCloudflareChanges(changes)
		if err != nil {
			return err
		}
		_, err = output.Write(data)
		return err
	case cloudflareReplay:
		replay, err := cloudflare.Replay(input, scope)
		if err != nil {
			return err
		}
		data, err := v5.EncodeCloudflareReplay(replay)
		if err != nil {
			return err
		}
		_, err = output.Write(data)
		return err
	case cloudflareChains:
		chains, err := cloudflare.Reconcile(input, scope)
		if err != nil {
			return err
		}
		data, err := v5.EncodeCloudflareChains(chains)
		if err != nil {
			return err
		}
		_, err = output.Write(data)
		return err
	default:
		return errors.New("unknown Cloudflare review")
	}
}
