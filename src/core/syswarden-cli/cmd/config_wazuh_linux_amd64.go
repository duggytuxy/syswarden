//go:build linux && amd64

package cmd

import (
	"context"
	"errors"
	"os"

	"syswarden-cli/config"
	"syswarden-cli/pkg/system"
	"syswarden-cli/pkg/wazuhagent"

	"github.com/spf13/cobra"
)

var installWazuhAgentCmd = &cobra.Command{
	Use:   "install-wazuh-agent",
	Short: "Review or approve an offline first installation of the Wazuh 5 agent",
	Long:  "Requires the explicit install_agent and agent_version settings, an inactive configuration and a verified local archive in /root/syswarden-wazuh-5.0.0. No manager, enrollment, log configuration or SYSwarden activation is authorized.",
	Args:  cobra.NoArgs,
}

func init() {
	installWazuhAgentCmd.RunE = installSelectedWazuhAgent
	installWazuhAgentCmd.Flags().String("approve-plan", "", "Exact Wazuh package plan SHA-256 from the current review window")
	configCmd.AddCommand(installWazuhAgentCmd)
}

func checkWazuhContext() error {
	for _, name := range []string{"SYSWARDEN_PKG_INSTALL", "SYSWARDEN_OFFLINE_QUALIFICATION", "DPKG_MAINTSCRIPT_PACKAGE", "DPKG_FRONTEND_LOCKED", "RPM_INSTALL_PREFIX", "APK_PACKAGE_NAME"} {
		if _, ok := os.LookupEnv(name); ok {
			return errors.New("a package hook cannot authorize Wazuh installation")
		}
	}
	if system.OfflineQualificationOperation() {
		return errors.New("Wazuh installation is unavailable during offline qualification")
	}
	return nil
}

func selectedWazuhAgent(c *config.Config) bool {
	return c != nil && c.EnableWazuh && c.WazuhInstallAgent && c.WazuhAgentVersion == config.ApprovedWazuhAgentVersion
}

func requireSettledWazuhRequest(c *config.Config) error {
	if c != nil && (c.WazuhInstallAgent || c.WazuhAgentVersion != "") {
		return errors.New("review the separate syswarden config install-wazuh-agent operation and clear install_agent and agent_version before ordinary activation")
	}
	return nil
}

func installSelectedWazuhAgent(cmd *cobra.Command, _ []string) (result error) {
	if cmd != installWazuhAgentCmd || cmd.Flags().Changed("config") || os.Geteuid() != 0 || os.Getuid() != 0 {
		return errors.New("administrator Wazuh package review required")
	}
	if err := checkWazuhContext(); err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		return errors.New("missing Wazuh activation context")
	}
	approval, err := cmd.Flags().GetString("approve-plan")
	if err != nil {
		return err
	}
	if err = readonlyConfigurationLifecyclePreflight(cmd); err != nil {
		return err
	}
	policy, err := config.CaptureActivationPolicy(ctx, configEditorRoot)
	if err != nil {
		return err
	}
	review := policy.Review()
	selected, err := policy.Configuration(ctx)
	if err != nil || review.UnknownKeyCount != 0 || review.DeprecatedKeyCount != 0 || !selectedWazuhAgent(selected) {
		return errors.New("a valid complete TOML policy with explicit Wazuh 5 installation consent is required")
	}
	custody, err := policy.HoldActivationAbsent(ctx)
	if err != nil {
		return errors.New("Wazuh package installation requires an inactive SYSwarden policy with no activation history")
	}
	defer func() { result = errors.Join(result, custody.Close()) }()
	host, err := policy.HostSHA256()
	if err != nil {
		return err
	}
	guard := func(check context.Context) error {
		if err := checkWazuhContext(); err != nil {
			return err
		}
		if err := preflightAPKActivation(check); err != nil {
			return err
		}
		if err := refusePendingModuleEditHook(); err != nil {
			return err
		}
		if err := readonlyConfigurationLifecyclePreflight(cmd); err != nil {
			return err
		}
		now, err := policy.HostSHA256()
		if err != nil || now != host {
			return errors.New("Wazuh host binding changed")
		}
		return custody.Revalidate(check)
	}
	return wazuhagent.Install(ctx, cmd.OutOrStdout(), wazuhagent.Scope{Policy: review.Digest, Host: host, Absence: custody.SHA256()}, approval, guard)
}
