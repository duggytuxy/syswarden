//go:build linux

package cmd

import (
	"github.com/spf13/cobra"
	"syswarden-cli/pkg/system"
)

var internalNativeRemovalAdmissionCmd = &cobra.Command{
	Use:    "internal-native-removal-admission",
	Short:  "Check native removal readiness before dpkg changes package state",
	Hidden: true,
	Args:   cobra.NoArgs,
	RunE:   func(cmd *cobra.Command, _ []string) error { return system.NativeRemovalAdmission(cmd.Context()) },
}

func init() { rootCmd.AddCommand(internalNativeRemovalAdmissionCmd) }
