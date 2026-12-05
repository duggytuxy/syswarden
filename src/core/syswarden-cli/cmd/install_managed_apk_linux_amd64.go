//go:build linux && amd64

package cmd

import (
	"errors"

	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

func init() {
	var bundle, name, version string
	var resume bool
	command := &cobra.Command{
		Use:   "native-apk",
		Short: "Install a signed first APK and complete its managed recovery hook",
		Long:  "Install an exact local release bundle using the native APK trust store and a sealed archive. This requires installed dependencies. An existing protected /etc/apk/commit_hooks.d is preserved. A missing, unclaimed directory is enrolled during the signed installation. Resume only completes a recorded successful native transaction.",
		Args:  cobra.NoArgs,
		// A first installation has no installed configuration or removal authority.
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		RunE: func(cmd *cobra.Command, _ []string) error {
			if bundle == "" || name == "" || version == "" {
				return errors.New("native-apk requires --qualification-bundle, --package-name and --candidate-version")
			}
			return system.InstallManagedAPK(cmd.Context(), bundle, name, version, resume)
		},
	}
	command.Flags().StringVar(&bundle, "qualification-bundle", "", "protected local signed release bundle")
	command.Flags().StringVar(&name, "package-name", "", "exact APK product identity")
	command.Flags().StringVar(&version, "candidate-version", "", "exact signed release version")
	command.Flags().BoolVar(&resume, "resume", false, "complete the positively witnessed existing installation without running apk again")
	installCmd.AddCommand(command)
}
