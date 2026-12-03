package cmd

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"syswarden-cli/pkg/system"
)

func TestDebianPreparationStopsWritersBeforeRetentionAndLeavesNativeTeardownPending(t *testing.T) {
	originalCoordinate, originalWG, originalService := coordinateDebianPreparation, preflightPackageWireGuardRemoval, prepareFirewallStateForRemoval
	originalCron, originalAttest, oldBegin := removeOwnedCronStateForRemoval, attestRuntimeRetirementBeforeNativeErase, beginRemoval
	t.Cleanup(func() {
		coordinateDebianPreparation, preflightPackageWireGuardRemoval, prepareFirewallStateForRemoval = originalCoordinate, originalWG, originalService
		removeOwnedCronStateForRemoval, attestRuntimeRetirementBeforeNativeErase, beginRemoval = originalCron, originalAttest, oldBegin
		preparePackageRemovalCmd.SetOut(nil)
	})
	for _, writerFails := range []bool{false, true} {
		var events []string
		var out bytes.Buffer
		preparePackageRemovalCmd.SetOut(&out)
		stopError := errors.New("retained writer")
		preflightPackageWireGuardRemoval = func() error { events = append(events, "wireguard preflight"); return nil }
		beginRemoval = func() error { t.Fatal("legacy publication ran"); return nil }
		prepareFirewallStateForRemoval = func() error {
			events = append(events, "writers")
			if writerFails {
				return stopError
			}
			return nil
		}
		removeOwnedCronStateForRemoval = func() error { t.Fatal("retired registered state before native admission"); return nil }
		attestRuntimeRetirementBeforeNativeErase = func() error { t.Fatal("returned complete native cleanup"); return nil }
		coordinateDebianPreparation = func(_ context.Context, quiesce func(func() error) error) (system.DebianRemovalPreparation, error) {
			if err := quiesce(func() error { events = append(events, "original barrier"); return nil }); err != nil {
				return system.DebianOperatorPrepared, err
			}
			events = append(events, "retention")
			return system.DebianOperatorPrepared, nil
		}
		err := preparePackageRemovalCmd.RunE(preparePackageRemovalCmd, nil)
		expected := []string{"wireguard preflight", "original barrier", "writers"}
		if writerFails {
			if !errors.Is(err, stopError) || out.Len() != 0 {
				t.Fatal("writer failure admitted", err, out.String())
			}
		} else {
			expected = append(expected, "retention")
			if err != nil || !strings.Contains(out.String(), "original Debian removal command") {
				t.Fatal("expected pending native teardown", err, out.String())
			}
		}
		if !slices.Equal(events, expected) {
			t.Fatalf("incorrect preparation order %v", events)
		}
	}
}

func TestDebianNativePreparationUsesPublishedBarrierOnce(t *testing.T) {
	coordinate, begin, cron := coordinateDebianPreparation, beginRemoval, removeOwnedCronStateForRemoval
	t.Cleanup(func() {
		coordinateDebianPreparation, beginRemoval, removeOwnedCronStateForRemoval = coordinate, begin, cron
	})
	stop := errors.New("observed native teardown")
	beginRemoval = func() error { t.Fatal("native publication repeated by generic teardown"); return nil }
	removeOwnedCronStateForRemoval = func() error { return stop }
	for _, phase := range []system.DebianRemovalPreparation{system.DebianNativeQuiesced, 255} {
		coordinateDebianPreparation = func(context.Context, func(func() error) error) (system.DebianRemovalPreparation, error) {
			return phase, nil
		}
		err := preparePackageRemovalCmd.RunE(preparePackageRemovalCmd, nil)
		if err == nil || errors.Is(err, stop) != (phase == system.DebianNativeQuiesced) {
			t.Fatalf("unexpected native teardown for phase %d: %v", phase, err)
		}
	}
}
