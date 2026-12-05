package cmd

import (
	"encoding/json"
	"fmt"
	"syswarden-cli/pkg/network"

	"github.com/spf13/cobra"
)

var inspectWireGuardLineageRetirement = network.InspectWireGuardLineageRetirement
var applyWireGuardLineageRetirement = network.ApplyWireGuardLineageRetirement

func runWireGuardLineageRetirement(cmd *cobra.Command, apply bool, approved string) error {
	var plan network.WireGuardLineageRetirementPlan
	var err error
	if apply {
		plan, err = applyWireGuardLineageRetirement(cmd.Context(), approved)
	} else {
		plan, err = inspectWireGuardLineageRetirement(cmd.Context())
	}
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	digest, err := network.WireGuardLineageRetirementSHA256(plan)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\n\nPlan SHA-256: %s\n", raw, digest); err != nil {
		return err
	}
	if !plan.SafeToApply {
		return fmt.Errorf("lineage archival has no supported approved continuation")
	}
	if plan.State == "complete" {
		if apply {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Completed recovery records are durably retained in private archives. No VPN was activated. A fresh installation must still pass its own ownership, configuration and activation checks.")
		} else {
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Completed archives are present. Inspection does not establish synchronization durability. To revalidate and synchronize this exact custody, apply: sudo syswarden recover-wireguard --retire-owned-lineage --apply --plan-sha256 %s\n", digest)
		}
		return err
	}
	prefix := "Dry run only."
	if apply {
		prefix = "The archival operation remains incomplete. A new review is required before continuation."
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s Review the retained records and exact next phase before applying: sudo syswarden recover-wireguard --retire-owned-lineage --apply --plan-sha256 %s\nPrivate recovery evidence remains preserved; this operation never activates the VPN.\n", prefix, digest)
	return err
}
