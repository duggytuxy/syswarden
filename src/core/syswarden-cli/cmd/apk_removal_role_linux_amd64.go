//go:build linux && amd64

package cmd

import (
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

var internalAPKRemovalRoleCmd = &cobra.Command{
	Use:       "internal-apk-removal-role <role>",
	Short:     "Consume the original APK family bootstrap descriptors",
	Hidden:    true,
	Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
	ValidArgs: []string{"native", "native-lock-stop", "supervisor-lock-stop", "keeper-lock-stop", "outside-lock-stop", "outside-preparation"},
	RunE: func(cmd *cobra.Command, args []string) error {
		return system.RunAPKRemovalRole(cmd.Context(), args[0])
	},
}

func init() {
	rootCmd.AddCommand(internalAPKRemovalRoleCmd)
}
