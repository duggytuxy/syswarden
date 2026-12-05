//go:build linux

package cmd

import (
	"errors"
	"github.com/spf13/cobra"
	"syswarden-cli/pkg/system"
)

var runInternalNativeRepairHook = system.NativeRepairHook

var internalNativeRepairHookCmd = &cobra.Command{
	Use:    "internal-native-repair-hook",
	Short:  "Consume an authenticated live exact native repair handshake",
	Hidden: true,
	Args:   cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if cmd.Context() == nil {
			return errors.New("native repair hook requires a bounded live context")
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		plan, err := cmd.Flags().GetString("execution-plan")
		if err != nil {
			return err
		}
		phase, err := cmd.Flags().GetString("phase")
		if err != nil {
			return err
		}
		if len(plan) != 64 {
			return errors.New("native repair hook requires an exact execution plan digest")
		}
		for _, value := range []byte(plan) {
			if !(value >= '0' && value <= '9' || value >= 'a' && value <= 'f') {
				return errors.New("native repair hook requires a lowercase execution plan digest")
			}
		}
		if phase != "pre-install" && phase != "post-install" && phase != "pre-remove" && phase != "post-remove" {
			return errors.New("native repair hook phase is not supported")
		}
		// Plan strings and command selection grant no authority. The system handler
		// authenticates the retained helper and actual live native coordinator.
		return runInternalNativeRepairHook(cmd.Context(), plan, phase)
	},
}

func init() {
	internalNativeRepairHookCmd.Flags().String("execution-plan", "", "Exact retained native execution proposal SHA-256")
	internalNativeRepairHookCmd.Flags().String("phase", "", "Exact native pre/post-install or pre/post-remove phase")
	rootCmd.AddCommand(internalNativeRepairHookCmd)
}
