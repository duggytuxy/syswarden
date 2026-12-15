package cmd

import (
	"fmt"
	"os"
	"syswarden-cli/pkg/firewall"
	"syswarden-cli/pkg/network"
	"syswarden-cli/pkg/system"
	"time"

	"github.com/spf13/cobra"
)

var auditCmd = &cobra.Command{
	Use:   "audit",
	Short: "Run a local SYSwarden operational diagnostic",
	Long:  "Checks selected local services, files, firewall state, and configuration. Its output is not a compliance certification.",
	Run: func(cmd *cobra.Command, args []string) {
		system.RunAudit()
		fmt.Fprintln(cmd.OutOrStdout(), "\n=== Native firewall structure ===")
		sample := observeTopology(cmd.Context(), firewall.ObserveEnforcement, time.Now)
		writeTopologyAudit(cmd.OutOrStdout(), sample, time.Now())
		_, _ = fmt.Fprintln(os.Stdout, "\n=== Threat Feed Provenance ===")
		network.WriteFeedProvenanceAudit(os.Stdout)
	},
}

func init() { rootCmd.AddCommand(auditCmd) }
