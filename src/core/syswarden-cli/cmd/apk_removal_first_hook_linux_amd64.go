//go:build linux && amd64

package cmd

import (
	"context"
	"errors"

	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

func newAPKRemovalFirstHookCommand(run func(context.Context, string, string) error) *cobra.Command {
	validate := func(cmd *cobra.Command, args []string) error {
		if err := cobra.ExactArgs(2)(cmd, args); err != nil {
			return err
		}
		if args[0] != "etc/apk/commit_hooks.d/00-syswarden-removal-v1" || args[1] != "pre-commit" {
			return errors.New("APK first hook requires its fixed gate and pre-commit phase")
		}
		if flag := cmd.Flag("config"); flag != nil && flag.Changed {
			return errors.New("APK first hook uses only its original protected attempt binding")
		}
		return nil
	}
	return &cobra.Command{
		Use:    "internal-apk-removal-first-hook <gate> <phase>",
		Short:  "Bind the genuine first APK hook to its original guarded transaction",
		Hidden: true,
		Args:   validate,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd, args); err != nil {
				return err
			}
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if run == nil {
				return errors.New("APK first-hook binding is unavailable")
			}
			return run(cmd.Context(), args[0], args[1])
		},
	}
}

var internalAPKRemovalFirstHookCmd = newAPKRemovalFirstHookCommand(system.RunAPKRemovalFirstHook)

func init() {
	rootCmd.AddCommand(internalAPKRemovalFirstHookCmd)
}
