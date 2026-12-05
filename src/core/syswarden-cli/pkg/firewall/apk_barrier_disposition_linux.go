//go:build linux

package firewall

import (
	"context"
	"errors"
	"os"
	"slices"

	"syswarden-cli/pkg/cronstate"
	"syswarden-cli/pkg/system"
)

// VerifyErasedAPKBarrierFirewall observes the live kernel and persisted
// producers independently of the erased CLI configuration. It uses only the
// read operations of the removal verifier.
func VerifyErasedAPKBarrierFirewall(ctx context.Context, lifecycle func() error) error {
	if lifecycle == nil || ctx == nil || ctx.Err() != nil || firewallCleanupEffectiveUserID() != 0 {
		return errors.New("APK barrier firewall review requires a live root context")
	}
	if err := PreflightHistoricalFail2banRemoval(); err != nil {
		return err
	}
	// The core verifier can inspect the supported loader's effective entry
	// points and its complete literal include graph even after package erase.
	root, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer root.Close()
	host := nftPersistenceFilesystem{root: root}
	if err := refusePendingAuthoritativeTransaction(host); err != nil {
		return err
	}
	productGuard := func() error {
		options := cronstate.DefaultOptions(system.ReadOnlyRootCrontabEvidence)
		options.RevalidateLifecycle = lifecycle
		return cronstate.VerifyAbsentForRemoval(options)
	}
	inspection, err := inspectNFTRemovalProducersUsing(ctx, host, inspectNFTPersistenceLoader, productGuard)
	if err != nil {
		return err
	}
	entries := slices.Clone(knownNFTPersistenceEntryPoints)
	for _, path := range inspection.entries {
		if !slices.Contains(entries, path) {
			entries = append(entries, path)
		}
	}
	if err := preflightNFTPersistenceEntryPoints(host, entries); err != nil {
		return err
	}
	runner, err := uninstallNFTRunnerFactory()
	if err != nil {
		return err
	}
	tables, err := listExistingReservedNFTablesForUninstall(ctx, runner)
	if err != nil {
		return err
	}
	if len(tables) != 0 {
		return errors.New("APK barrier disposition requires absence of product nftables tables")
	}
	handles, err := listLegacyWireGuardForwardRuleHandles(ctx, runner)
	if err != nil {
		return err
	}
	if len(handles) != 0 {
		return errors.New("APK barrier disposition found a legacy WireGuard rule")
	}
	if err := preflightLegacyIPTablesUsing(ctx, runner); err != nil {
		return err
	}
	return inspection.verify(ctx)
}
