//go:build linux && amd64

package cmd

import (
	"github.com/spf13/cobra"
	"syswarden-cli/config"
	"testing"
)

func TestWazuhAgentApprovalIsSeparate(t *testing.T) {
	other := &cobra.Command{Use: "install-wazuh-agent"}
	if commandRequiresAutomaticConfigLoad(installWazuhAgentCmd) || !commandRequiresAutomaticConfigLoad(other) || activationOperation(installWazuhAgentCmd) != "" {
		t.Fatal("package-only command shares runtime activation authority")
	}
	if err := installSelectedWazuhAgent(other, nil); err == nil {
		t.Fatal("lookalike command accepted")
	}
	c := &config.Config{EnableWazuh: true}
	if selectedWazuhAgent(c) || requireSettledWazuhRequest(c) != nil {
		t.Fatal("legacy consent changed")
	}
	c.WazuhAgentVersion = config.ApprovedWazuhAgentVersion
	if selectedWazuhAgent(c) || requireSettledWazuhRequest(c) == nil {
		t.Fatal("version alone authorized install")
	}
	c.WazuhInstallAgent = true
	if !selectedWazuhAgent(c) || requireSettledWazuhRequest(c) == nil {
		t.Fatal("request must require dedicated approval")
	}
	c.EnableWazuh = false
	if selectedWazuhAgent(c) || selectedWazuhAgent(nil) {
		t.Fatal("unselected agent supported")
	}
	for _, key := range []string{"SYSWARDEN_PKG_INSTALL", "SYSWARDEN_OFFLINE_QUALIFICATION", "DPKG_MAINTSCRIPT_PACKAGE", "DPKG_FRONTEND_LOCKED", "RPM_INSTALL_PREFIX", "APK_PACKAGE_NAME"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "")
			if checkWazuhContext() == nil {
				t.Fatal("package context accepted")
			}
		})
	}
}
