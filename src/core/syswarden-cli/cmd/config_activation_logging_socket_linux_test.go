//go:build linux

package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"

	"syswarden-cli/config"
)

func TestFirstLoggingBridgePreflightRequiresCurrentListenerEvidence(t *testing.T) {
	candidate := strings.Repeat("a", 64)
	guarded := errors.New("occupied historical logging endpoint")
	original := preflightHistoricalDEBLoggingSocket
	t.Cleanup(func() { preflightHistoricalDEBLoggingSocket = original })
	for _, row := range []struct {
		name                                  string
		waap, bridge, applied, receipt, owner bool
		previous                              string
		guard, allow                          bool
	}{
		{"first activation", true, true, false, false, false, "", true, false},
		{"original candidate still running under separate pending approval", true, true, false, true, true, candidate, true, true},
		{"previously applied bridge disabled with foreign endpoint", true, true, true, true, false, candidate, true, false},
		{"policy changed with demonstrated original listener", true, true, true, true, true, candidate, true, true},
		{"different image with occupied endpoint", true, true, true, true, true, strings.Repeat("b", 64), true, false},
		{"unselected bridge", false, true, false, false, false, "", false, false},
		{"disabled bridge", true, false, false, false, false, "", false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			proposed := &config.Config{WAAPEnabled: row.waap, LogBridgeEnabled: row.bridge}
			previous := config.ActivationApprovalReview{Applied: row.applied, CoreExecutableSHA256: row.previous}
			if row.receipt {
				previous.SHA256 = strings.Repeat("c", 64)
			}
			preflightHistoricalDEBLoggingSocket = func(ctx context.Context, image string, inspectCurrent bool) error {
				if ctx == nil || image != candidate {
					t.Fatal("wrong socket observation scope")
				}
				if inspectCurrent && row.owner {
					return nil
				}
				return guarded
			}
			observe := firstLoggingBridgePreflight(proposed, previous, candidate)
			if (observe != nil) != row.guard {
				t.Fatal("incorrect historical logging scope")
			}
			if observe != nil && (observe(t.Context()) == nil) != row.allow {
				t.Fatal("incorrect current listener admission")
			}
		})
	}
}
