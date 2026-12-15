package cmd

import (
	"context"
	"fmt"
	"io"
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
		writeFirewallAudit(cmd.Context(), cmd.OutOrStdout(), firewall.ObserveFirewallStructure, time.Now)
		_, _ = fmt.Fprintln(os.Stdout, "\n=== Threat Feed Provenance ===")
		network.WriteFeedProvenanceAudit(os.Stdout)
	},
}

func init() { rootCmd.AddCommand(auditCmd) }

// The portable v1 receipt covers input and ingress only. Forwarding shares
// the read budget and generation but has an independent, local-only result.
func writeFirewallAudit(ctx context.Context, w io.Writer, read func(context.Context) (firewall.FirewallStructure, error), clock func() time.Time) {
	forward := "unknown"
	sample := observeTopology(ctx, func(ctx context.Context) (uint32, string, string, error) {
		r, err := read(ctx)
		if err == nil && topologyLayer(r.Forward) {
			forward = r.Forward
		}
		return r.Generation, r.Input, r.Ingress, err
	}, clock)
	now := clock()
	writeTopologyAudit(w, sample, now)
	switch sample.status(now) {
	case "stale":
		forward = "stale"
	case "unknown":
		forward = "unknown"
	}
	fmt.Fprintln(w, "NFT FORWARD (docker_protect):", forward)
	fmt.Fprintln(w, "Forwarding structure only. Container reachability and packet outcomes remain unverified.")
}
