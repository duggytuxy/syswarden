package main

import "syswarden-core/config"

type observationGate struct {
	load, verify func() error
	policy       func() (config.LoadedActivation, error)
}

// Reload the on-disk approval at both ends of a finite review. A pipe
// can remain open long after the original approval was withdrawn.
func (g observationGate) activation() (config.LoadedActivation, error) {
	if err := g.load(); err != nil {
		return config.LoadedActivation{}, err
	}
	if err := g.verify(); err != nil {
		return config.LoadedActivation{}, err
	}
	return g.policy()
}
