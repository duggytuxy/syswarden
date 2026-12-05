//go:build linux

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/system"
)

// The package-script invocation of install remains independent of enrollment.
func newDEBInstallOriginCommand() *cobra.Command {
	var bundle, version, name, approve string
	var resume bool
	var descriptor int32
	cmd := &cobra.Command{
		Use: "native-deb", Short: "Install a fresh Debian package from its signed bundle and retain its installation origin",
		Args: cobra.NoArgs,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if flag := cmd.Flag("config"); flag != nil && flag.Changed {
				return errors.New("fresh Debian enrollment requires fixed system paths")
			}
			if err := enforceNativeUpdateDebt(cmd); err != nil {
				return err
			}
			if err := enforceWireGuardPolicyTransition(cmd); err != nil {
				return err
			}
			if err := enforceRemovalState(cmd); err != nil {
				return err
			}
			if err := refusePendingModuleEditHook(); err != nil {
				return err
			}
			return refusePendingFirewallTransactionHook()
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("approve") && (!resume || approve == "") {
				return errors.New("an explicit Debian recovery approval requires --resume and a review digest")
			}
			if resume {
				review, digest, err := system.RecoverNativeDEBInstall(cmd.Context(), bundle, version, name, descriptor, approve)
				if err != nil {
					return err
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
					Review    system.DEBInstallRecoveryReview `json:"review"`
					Approval  string                          `json:"approval_sha256"`
					Completed bool                            `json:"completed"`
				}{review, digest, approve != ""})
			}
			var err error
			if cmd.Flags().Changed("archive-fd") {
				err = system.InstallSubmittedNativeDEB(cmd.Context(), bundle, version, name, descriptor)
			} else {
				err = system.InstallNativeDEBFinishOrigin(cmd.Context(), bundle, version, name)
			}
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "The signed package completed its original Debian installation and its enrollment was sealed.")
			return err
		},
	}
	cmd.Flags().BoolVar(&resume, "resume", false, "Review the original successful dpkg exit after a cold boot without rerunning the installation")
	cmd.Flags().StringVar(&approve, "approve", "", "Complete the reviewed original installation using its exact recovery approval")
	cmd.Flags().Int32Var(&descriptor, "archive-fd", -1, "Install the verified bytes from this inherited sealed DEB descriptor (at least 3)")
	cmd.Flags().StringVar(&bundle, "bundle", "", "Root-owned signed qualification bundle directory")
	cmd.Flags().StringVar(&version, "version", "", "Signed release version")
	cmd.Flags().StringVar(&name, "package", "", "Native Debian package identity")
	for _, key := range []string{"bundle", "version", "package"} {
		_ = cmd.MarkFlagRequired(key)
	}
	return cmd
}
func init() { installCmd.AddCommand(newDEBInstallOriginCommand()) }
