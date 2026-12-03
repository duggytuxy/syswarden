package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"syswarden-cli/pkg/integration"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

var uninstallHostSystem = func() error { return uninstallPreparedHost(context.Background(), false) }
var uninstallDeclaredHostSystem = func(ctx context.Context) error { return uninstallPreparedHost(ctx, true) }

func uninstallPreparedHost(ctx context.Context, retained bool) error {
	completion, err := renderStandaloneCompletionPayload()
	if err != nil {
		return err
	}
	if err := system.RemoveUninstallCompletionPayload(completion); err != nil {
		return err
	}
	return system.UninstallSystemWithDeclaredCompletion(ctx, retained, integration.ObserveStandaloneCompletion)
}

func renderStandaloneCompletionPayload() (string, error) {
	var completion bytes.Buffer
	if err := rootCmd.GenBashCompletionV2(&completion, !rootCmd.CompletionOptions.DisableDescriptions); err != nil {
		return "", fmt.Errorf("render exact standalone completion payload: %w", err)
	}
	return completion.String(), nil
}

type standaloneFinalizationRoute struct{}

var preflightUninstall = system.PreflightUninstall
var standaloneFinalizationPending = system.StandaloneFinalizationPending
var resumeStandaloneFinalization = system.ResumeStandaloneFinalization

var uninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Delete SYSwarden services, rules, configuration, data, and logs",
	Long:  "Removes a standalone installation after verified cleanup. Standard native packages require their package manager. An exactly attested optional RHEL package-owned profile permits runtime preparation only. RPM then removes its preserved payload. This operation does not restore every prior host setting.",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := preflightUninstall(); err != nil {
			return err
		}
		ctx := removalCommandContext(cmd)
		selected, classified := ctx.Value(standaloneFinalizationRoute{}).(bool)
		if classified && !selected {
			// Ordinary startup already prepared the host. A new external marker
			// must be retried through terminal preflight.
			if pending, err := standaloneFinalizationPending(); err != nil {
				return err
			} else if pending {
				return errors.New("standalone finalizing marker appeared after command preflight; preserve removal state and retry")
			}
		} else {
			if resumed, err := resumeStandaloneFinalization(ctx, integration.ObserveStandaloneCompletion); err != nil || resumed {
				return err
			}
			if selected {
				return errors.New("standalone finalizing marker disappeared after command preflight; preserve removal state and retry")
			}
		}
		retained, err := standaloneCompletionForRemoval(ctx)
		if err != nil {
			return err
		}
		if err := prepareVerifiedFirewallRemoval(ctx, retained); err != nil {
			return err
		}
		if retained {
			err = uninstallDeclaredHostSystem(ctx)
		} else {
			err = uninstallHostSystem()
		}
		if err != nil {
			return fmt.Errorf("uninstall SYSwarden host state: %w", err)
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(uninstallCmd)
}
