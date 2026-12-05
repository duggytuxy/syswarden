package cmd

import (
	"errors"
	"fmt"
	"syswarden-cli/config"
	"syswarden-cli/pkg/firewall"
	"syswarden-cli/pkg/integration"
	"syswarden-cli/pkg/network"

	"github.com/spf13/cobra"
)

var noRestart bool
var applyPoliciesForReload = firewall.ApplyPoliciesAndRetireUnselectedFeeds
var ensurePersistentBlocklistPairForReload = firewall.EnsurePersistentBlocklistPair
var ensurePersistentWhitelistPairForReload = firewall.EnsurePersistentWhitelistPair
var recoverPendingWireGuardForwardingForReload = network.RecoverPendingWireGuardForwardingState
var recoverPendingWireGuardForReload = network.RecoverPendingWireguardState
var preflightWireGuardForReload = network.PreflightWireguard
var setupWireGuardForReload = network.SetupWireguard
var setupWAFForReload = integration.SetupWAFLogForwarder
var setupSIEMForReload = integration.SetupSIEM
var setupAbuseForReload = integration.SetupAbuseIPDB

var reloadCmd = &cobra.Command{
	Use:   "reload",
	Short: "Reapply policy and normally restart syswarden-core",
	RunE: func(cmd *cobra.Command, args []string) (result error) {
		defer func() { result = closeConfigurationActivation(cmd, result) }()
		if err := preflightWireGuardPolicyTransition(); err != nil {
			return fmt.Errorf("WireGuard policy transition requires recovery before lifecycle mutation: %w", err)
		}
		if configurationActivationExecution(cmd) != nil {
			if err := beginConfigurationActivationApplication(cmd); err != nil {
				return fmt.Errorf("activation authority changed before reload effects: %w", err)
			}
		}
		if err := preflightConfiguredCronScheduling(); err != nil {
			return fmt.Errorf("cron scheduling preflight failed before reload mutation: %w", err)
		}
		if err := preflightConfiguredFirewallBackend(); err != nil {
			return fmt.Errorf("firewall backend preflight failed before reload mutation: %w", err)
		}
		for _, line := range config.ModulePlan(config.GlobalConfig) {
			fmt.Println("[PLAN] " + line)
		}
		if err := recoverPendingWireGuardForwardingForReload(); err != nil {
			return fmt.Errorf("WireGuard forwarding persistence recovery failed before reload mutation: %w", err)
		}
		if err := recoverPendingWireGuardForReload(); err != nil {
			return fmt.Errorf("WireGuard transaction recovery failed before reload mutation: %w", err)
		}
		if err := preflightWireGuardForReload(); err != nil {
			return fmt.Errorf("WireGuard preflight failed before reload mutation: %w", err)
		}
		if err := preflightModuleDependencies(); err != nil {
			return fmt.Errorf("selected module prerequisite failed before reload mutation: %w", err)
		}
		if err := ensurePersistentBlocklistPairForReload(); err != nil {
			return fmt.Errorf("persistent blocklist initialization failed before policy reload: %w", err)
		}
		if err := ensurePersistentWhitelistPairForReload(); err != nil {
			return fmt.Errorf("persistent whitelist initialization failed before policy reload: %w", err)
		}
		fmt.Println("[*] Reloading SYSwarden configuration from memory...")
		var failures []error

		// Re-apply Firewall and Whitelists based on new config
		firewallReady := true
		if err := applyPoliciesForReload(); err != nil {
			fmt.Printf("[ERROR] Firewall reload failed: %v\n", err)
			failures = append(failures, fmt.Errorf("firewall reload: %w", err))
			firewallReady = false
		}

		// Re-apply Wireguard if changed
		if firewallReady {
			if err := setupWireGuardForReload(); err != nil {
				fmt.Printf("[ERROR] Wireguard reload failed: %v\n", err)
				failures = append(failures, fmt.Errorf("WireGuard reload: %w", err))
			}
		} else {
			fmt.Println("[WARN] WireGuard reload skipped because the authoritative firewall transaction failed.")
		}

		// Reconcile the optional SIEM forwarder before its WAF-owned imfile input.
		rsyslogFailures := reloadRsyslogIntegrations()
		failures = append(failures, rsyslogFailures...)
		// Never activate producer grants while an older generic imfile bridge is
		// still active. Standard startup also uses this reload as a dependency.
		if config.GlobalConfig != nil && (config.GlobalConfig.TrustedLogProducers != "" || config.GlobalConfig.TrustedSyslogProducers != "") && len(rsyslogFailures) > 0 {
			return fmt.Errorf("explicit log producer policy cannot activate before verified rsyslog reconciliation: %w", errors.Join(failures...))
		}

		// Re-apply AbuseIPDB / Telemetry configuration
		if err := setupAbuseForReload(); err != nil {
			fmt.Printf("[ERROR] AbuseIPDB reload failed: %v\n", err)
			failures = append(failures, fmt.Errorf("AbuseIPDB reload: %w", err))
		}

		// Re-apply Background Cron Orchestration (Repairs missing jobs)
		fmt.Println("[*] Verifying background orchestration...")
		if err := network.SetupFeedsCron(); err != nil {
			fmt.Printf("[WARN] Threat feeds cron repair failed: %v\n", err)
			failures = append(failures, fmt.Errorf("threat feeds cron repair: %w", err))
		}
		if err := network.SetupHACluster(firewall.AllowConfiguredHAPeer); err != nil {
			fmt.Printf("[WARN] HA cluster cron repair failed: %v\n", err)
			failures = append(failures, fmt.Errorf("HA cluster cron repair: %w", err))
		}

		// Restart Daemons gracefully
		if !noRestart {
			fmt.Println("[*] Restarting background engines...")
			if err := restartCoreService(); err != nil {
				fmt.Printf("[WARN] syswarden-core restart failed: %v\n", err)
				failures = append(failures, fmt.Errorf("core service restart: %w", err))
			}
		}

		fmt.Println(reloadCompletionMessage(len(failures) > 0))
		if len(failures) > 0 {
			return fmt.Errorf("reload sequence did not reach a verified state: %w", errors.Join(failures...))
		}
		return markConfigurationActivationApplied(cmd)
	},
}

func reloadRsyslogIntegrations() []error {
	var failures []error
	if err := setupSIEMForReload(); err != nil {
		fmt.Printf("[ERROR] SIEM integration reload failed: %v\n", err)
		failures = append(failures, fmt.Errorf("SIEM integration reload: %w", err))
	}
	if err := setupWAFForReload(); err != nil {
		fmt.Printf("[ERROR] WAF Log Bridge reload failed: %v\n", err)
		failures = append(failures, fmt.Errorf("WAF log bridge reload: %w", err))
	}
	return failures
}

func reloadCompletionMessage(hadReportedError bool) string {
	if hadReportedError {
		return "[WARNING] Reload sequence completed with reported errors; review the messages above and verify the resulting system state."
	}
	return "[INFO] Reload sequence completed; verify the resulting service and kernel state."
}

func init() {
	reloadCmd.Flags().BoolVar(&noRestart, "no-restart", false, "Do not restart syswarden-core.service (used by systemd)")
	rootCmd.AddCommand(reloadCmd)
}
