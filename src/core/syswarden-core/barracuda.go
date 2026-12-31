package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"syswarden-core/config"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/barracuda"

	"github.com/spf13/viper"
)

const (
	barracudaFrames   = "--v5-barracuda-frames"
	barracudaObserve  = "--v5-barracuda-observe"
	barracudaCompare  = "--v5-barracuda-compare"
	barracudaTimeline = "--v5-barracuda-timeline"
	barracudaReplay   = "--v5-barracuda-replay"
)

func (g observationGate) barracudaApproval() (config.LoadedActivation, error) {
	pin, err := g.activation()
	if err != nil {
		return config.LoadedActivation{}, err
	}
	if !viper.GetBool("integrations.barracuda.enabled") || viper.GetString("integrations.barracuda.mode") != "observe" {
		return config.LoadedActivation{}, errors.New("Barracuda observation is not enabled")
	}
	return pin, nil
}

// Review one finite input without starting the service, acquiring a writer,
// reading kernel state or transmitting data. Never print raw input on error.
func reviewBarracuda(input io.Reader, output io.Writer, g observationGate, command string) error {
	before, err := g.barracudaApproval()
	if err != nil {
		return err
	}
	var report bytes.Buffer
	if err := buildBarracudaReport(input, &report, command); err != nil {
		return err
	}
	if after, err := g.barracudaApproval(); err != nil || after != before {
		return errors.New("Barracuda approval changed during review")
	}
	_, err = report.WriteTo(output)
	return err
}

func buildBarracudaReport(input io.Reader, report *bytes.Buffer, command string) error {
	switch command {
	case barracudaObserve:
		batch, err := barracuda.Read(input)
		if err != nil {
			return err
		}
		return json.NewEncoder(report).Encode(batch.Summary())
	case barracudaFrames:
		frames, err := barracuda.ReadFrames(input)
		if err != nil {
			return err
		}
		data, err := v5.EncodeBarracudaFrames(frames)
		if err != nil {
			return err
		}
		_, err = report.Write(data)
		return err
	case barracudaReplay:
		replay, err := barracuda.ReadReplay(input)
		if err != nil {
			return err
		}
		data, err := v5.EncodeBarracudaReplay(replay)
		if err != nil {
			return err
		}
		_, err = report.Write(data)
		return err
	case barracudaCompare, barracudaTimeline:
		pair, err := barracuda.ReadPair(input)
		if err != nil {
			return err
		}
		if command == barracudaCompare {
			return json.NewEncoder(report).Encode(pair.Comparison())
		}
		timeline, err := pair.Timeline()
		if err != nil {
			return err
		}
		data, err := v5.EncodeBarracudaTimeline(timeline)
		if err != nil {
			return err
		}
		_, err = report.Write(data)
		return err
	default:
		return errors.New("unknown Barracuda review")
	}
}
