//go:build linux && amd64

package cmd

import (
	"context"
	"errors"
	"fmt"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

var registeredAPKRemovalAssess, registeredAPKRemovalApply *cobra.Command

func apkRemovalPreparationCommand(cmd *cobra.Command) bool {
	return cmd != nil && (cmd == registeredAPKRemovalAssess || cmd == registeredAPKRemovalApply)
}

func newAPKRemovalPreparationCommand(run func(context.Context, system.APKRemovalPreparationRequest) error) (*cobra.Command, *cobra.Command, *cobra.Command) {
	parent := &cobra.Command{Use: "prepare-apk-removal", Short: "Assess signed APK removal preparation without package erasure", Long: "Prepare only an exact inactive APK installation with absent product services from its signed local source. Assessment retains an identified private source backup and observes the stopped native transaction without changing executable permissions or confirming package removal. Apply requires fresh approval of the combined image-fencing and first-hook scope, original live custody and unused preparation and retirement namespaces. It temporarily removes executable permissions from the three signed product images, advances the same native transaction only to its verified blocked first hook, then restores the original modes and records restoration before aborting the transaction. Its temporary gate is removed only after original process closure. It creates no service-manager names. Neither operation erases the package, uninstalls the product, acknowledges a package hook or activates protection. Lost original owners or ambiguous effects retain explicit recovery debt.", Args: cobra.NoArgs}
	makeOperation := func(operation string) *cobra.Command {
		request := system.APKRemovalPreparationRequest{Operation: operation}
		args := func(cmd *cobra.Command, args []string) error {
			if err := cobra.NoArgs(cmd, args); err != nil {
				return err
			}
			if flag := cmd.Flag("config"); flag != nil && flag.Changed {
				return errors.New("APK preparation uses fixed protected configuration and does not accept --config")
			}
			if request.PackageName != "syswarden" && request.PackageName != "syswarden-base" {
				return errors.New("--package must explicitly select syswarden or syswarden-base")
			}
			if request.SourceBundle == "" || request.SourceVersion == "" {
				return errors.New("APK preparation requires both --source-bundle and --source-version; there is no network fallback")
			}
			if operation == "apply" && !inactiveAPKDigest(request.Approval) {
				return errors.New("--approve requires the exact assessed image-fencing and first-hook scope SHA-256")
			}
			return nil
		}
		short := "Assess image fencing and the first native hook without changing executable modes"
		if operation == "apply" {
			short = "Fence images, hold the first native hook and restore without package erasure"
		}
		cmd := &cobra.Command{Use: operation, Short: short, Args: args, RunE: func(cmd *cobra.Command, values []string) error {
			if err := args(cmd, values); err != nil {
				return err
			}
			if run == nil {
				return errors.New("APK preparation is unavailable")
			}
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if operation == "assess" {
				if _, err := fmt.Fprintln(cmd.ErrOrStderr(), "APK assessment retains an identified signed-source private backup. No package erasure or complete uninstall is authorized."); err != nil {
					return err
				}
			}
			return run(cmd.Context(), request)
		}}
		cmd.Flags().StringVar(&request.PackageName, "package", "", "exact installed APK identity: syswarden or syswarden-base")
		cmd.Flags().StringVar(&request.SourceBundle, "source-bundle", "", "protected signed bundle for the exact installed source; no network fallback")
		cmd.Flags().StringVar(&request.SourceVersion, "source-version", "", "exact signed installed source version")
		if operation == "apply" {
			cmd.Flags().StringVar(&request.Approval, "approve", "", "explicit approval of the exact assessed image-fencing and first-hook scope SHA-256")
		}
		return cmd
	}
	assess, apply := makeOperation("assess"), makeOperation("apply")
	parent.AddCommand(assess, apply)
	return parent, assess, apply
}

func init() {
	parent, assess, apply := newAPKRemovalPreparationCommand(system.PrepareAPKRemoval)
	registeredAPKRemovalAssess, registeredAPKRemovalApply = assess, apply
	rootCmd.AddCommand(parent)
}
