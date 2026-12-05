package cmd

import (
	"encoding/json"
	"fmt"
	"syswarden-cli/pkg/network"

	"github.com/spf13/cobra"
)

func runOwnedWireGuardMigration(cmd *cobra.Command, apply bool, approved string) error {
	var plan network.OwnedWireGuardMigration
	var err error
	if apply {
		plan, err = applyOwnedWireGuardMigration(cmd.Context(), approved)
	} else {
		plan, err = inspectOwnedWireGuardMigration(cmd.Context())
	}
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	digest, err := network.OwnedWireGuardMigrationSHA256(plan)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\n\nPlan SHA-256: %s\n", raw, digest); err != nil {
		return err
	}
	if apply {
		if plan.Systemd != nil && plan.State != "complete" && plan.SafeToApply {
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "The approved systemd migration phase completed. Review the new plan before continuing with: sudo syswarden recover-wireguard --migrate-owned-policy --apply --plan-sha256 %s\nThe VPN remains inactive; migration completion and activation are not yet established.\n", digest)
			return err
		}
		if plan.State != "complete" {
			return fmt.Errorf("inactive WireGuard migration did not complete")
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "Inactive policy migration completed. The service remains stopped and disabled. Original configuration and credentials are retained. VPN activation and traffic validation remain separate.")
	} else if plan.State == "complete" {
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "Inactive policy files and retained lineage are complete. Inspection does not establish synchronization durability; the exact reviewed apply can revalidate and synchronize this state without activating the VPN.")
	} else if plan.SafeToApply {
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Dry run only. After reviewing this exact inactive migration and confirming independent administration access, apply with: sudo syswarden recover-wireguard --migrate-owned-policy --apply --plan-sha256 %s\n", digest)
	} else {
		return fmt.Errorf("inactive policy migration has no supported apply state")
	}
	return err
}
