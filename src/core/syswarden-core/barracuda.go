package main

import (
	"encoding/json"
	"errors"
	"io"

	"syswarden-core/internal/barracuda"

	"github.com/spf13/viper"
)

// Review one finite input without starting the service, acquiring a writer,
// reading kernel state or transmitting data. Never print raw input on error.
func reviewBarracuda(input io.Reader, output io.Writer, load, verify func() error, compare bool) error {
	if err := load(); err != nil {
		return err
	}
	if err := verify(); err != nil {
		return err
	}
	if !viper.GetBool("integrations.barracuda.enabled") || viper.GetString("integrations.barracuda.mode") != "observe" {
		return errors.New("Barracuda observation is not enabled")
	}
	if compare {
		pair, err := barracuda.ReadPair(input)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(pair.Comparison())
	}
	batch, err := barracuda.Read(input)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(batch.Summary())
}
