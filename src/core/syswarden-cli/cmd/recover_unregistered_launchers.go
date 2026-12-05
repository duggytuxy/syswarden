package cmd

import (
	"encoding/json"
	"fmt"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

var inspectUnregisteredLauncherRetirement = system.InspectUnregisteredLauncherRetirement
var applyUnregisteredLauncherRetirement = system.ApplyUnregisteredLauncherRetirement

func runUnregisteredLauncherRetirement(cmd *cobra.Command, apply bool, digest string) error {
	if apply {
		if !inactiveAPKDigest(digest) {
			return fmt.Errorf("unregistered launcher retention requires the exact lowercase SHA-256 from review")
		}
		backup, err := applyUnregisteredLauncherRetirement(cmd.Context(), digest)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Original standalone aliases retained privately: %s\nContinue with the remaining absolute command: sudo /opt/syswarden/bin/syswarden-cli uninstall\nPrivate retained links are inert recovery evidence and must never be restored automatically.\n", backup)
		return err
	}
	plan, err := inspectUnregisteredLauncherRetirement(cmd.Context())
	if err != nil {
		return err
	}
	actual, err := system.UnregisteredLauncherRetirementPlanSHA256(plan)
	if err != nil {
		return err
	}
	wire, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\n\nPlan SHA-256: %s\nDry run only. This review does not establish creation ownership. Confirm that both exact aliases have no other consumer. Applying stops managed product services under the removal barrier and moves original link inodes into a private archive. It does not remove payload, edit native package registration or change shared directories. Native history, foreign package ownership and changed payload remain blocking. Apply with: sudo /opt/syswarden/bin/syswarden-cli recover-removal --retire-unregistered-launchers --confirm-exclusive-launchers --apply --plan-sha256 %s\n", wire, actual, actual)
	return err
}
