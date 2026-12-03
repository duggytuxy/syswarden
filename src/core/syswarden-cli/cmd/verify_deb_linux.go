//go:build linux

package cmd

import (
	"encoding/json"
	"errors"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/system"
)

func newVerifyDEBCommand() *cobra.Command {
	var bundle, version, name string
	var descriptor, opened int32
	command := &cobra.Command{
		Use: "verify-deb", Short: "Verify a sealed Debian archive against its signed release bundle",
		Long: "Run this independently trusted verifier before a first Debian installation. The caller must retain the same sealed archive descriptor for the package manager. The JSON result identifies the verified bytes. This command performs no installation and grants no manager authorization.",
		Args: cobra.NoArgs,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			// This independent verifier only reads the bundle and inherited archive.
			if flag := cmd.Flag("config"); flag != nil && flag.Changed {
				return errors.New("Debian archive verification does not use host configuration")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			var archive system.VerifiedNativeDEB
			var err error
			if cmd.Flags().Changed("opened-fd") {
				archive, err = system.VerifyNativeDEBOpenedArchive(cmd.Context(), bundle, version, name, descriptor, opened)
			} else {
				archive, err = system.VerifyNativeDEBForInstall(cmd.Context(), bundle, version, name, descriptor)
			}
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(archive)
		},
	}
	command.Flags().StringVar(&bundle, "bundle", "", "Root-owned signed qualification bundle directory")
	command.Flags().StringVar(&version, "version", "", "Signed release version")
	command.Flags().StringVar(&name, "package", "", "Native Debian package identity")
	command.Flags().Int32Var(&descriptor, "archive-fd", -1, "Inherited descriptor of the immutable DEB, at least 3")
	command.Flags().Int32Var(&opened, "opened-fd", -1, "Compare a separately supplied read-only descriptor to the same immutable file object")
	for _, flag := range []string{"bundle", "version", "package", "archive-fd"} {
		_ = command.MarkFlagRequired(flag)
	}
	return command
}

func init() { rootCmd.AddCommand(newVerifyDEBCommand()) }
