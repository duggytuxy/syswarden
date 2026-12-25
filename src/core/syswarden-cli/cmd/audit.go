package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"syswarden-cli/config"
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
		writeFirewallAudit(cmd.Context(), cmd.OutOrStdout(), firewall.ObserveConfiguredFirewallStructure, time.Now)
		_, _ = fmt.Fprintln(os.Stdout, "\n=== Threat Feed Provenance ===")
		network.WriteFeedProvenanceAudit(os.Stdout)
	},
}

func init() { rootCmd.AddCommand(auditCmd) }

// A single generation-bound read feeds the portable formats and the
// operator lines. Forwarding has an independent result within that read.
func writeFirewallAudit(ctx context.Context, w io.Writer, read topologyProbe, clock func() time.Time) {
	sample := observeTopology(ctx, read, clock)
	var now time.Time
	// Writes to earlier lines can block. Recheck the caller and the
	// original observation deadline before disclosing each new result.
	checkDelivery := func() {
		if clock == nil || ctx == nil {
			return
		}
		at := clock()
		deadline, bounded := ctx.Deadline()
		if ctx.Err() != nil || bounded && time.Until(deadline) <= 0 ||
			at.Before(now) || at.UTC().Before(now.UTC()) {
			sample = unknownTopology(sample.began)
		}
		now = at
	}
	checkDelivery()
	writeTopologyAudit(w, sample, now)
	fmt.Fprintln(w, "NFT FORWARD (docker_protect):", sample.forwardStatus(sample.status(now)))
	fmt.Fprintln(w, "Forwarding structure only. Container reachability and packet outcomes remain unverified.")
	if config.GlobalConfig != nil && config.GlobalConfig.FirewallPolicyMode == config.DeclaredPolicyMode {
		checkDelivery()
		writeDeclaredAudit(w, sample, now)
		checkDelivery()
		sample.writeDeclaredReceipt(w, now)
	}
	sample.writeForwardReceipt(w)
}

func writeDeclaredAudit(w io.Writer, sample topologyReceipt, now time.Time) {
	state := sample.declaredStatus(sample.status(now))
	fmt.Fprintln(w, "NFT DECLARED (operator-policy):", state)
	fmt.Fprintln(w, "Operator chain and dispatch only. Service readiness and reachability remain unverified.")
}
