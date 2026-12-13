package cmd

import (
	"fmt"

	"syswarden-cli/config"
	"syswarden-cli/pkg/platformpaths"

	"github.com/spf13/cobra"
)

var migrateConfigCmd = &cobra.Command{
	Use:   "migrate-config",
	Short: "Migrate from old config format to modular TOML format",
	Long: `Migrate your existing syswarden-auto.conf configuration file
to the new modular TOML format. This creates a new directory structure
with separated configuration files for each domain.

With --dry-run, migrated file contents are not written and the source and
destination filesystem are not modified.`,
	RunE: runConfigMigration,
	Args: cobra.NoArgs,
}

var configMigrateCmd = &cobra.Command{
	Use:   "migrate",
	Short: "Migrate the historical configuration to modular TOML",
	Long:  "Migrate the historical configuration to modular TOML. Use --retire-reporting separately to remove retired reporting settings from installed TOML before activation review. With --dry-run, neither the source nor destination filesystem is modified.",
	RunE:  runConfigMigration,
	Args:  cobra.NoArgs,
}

func runConfigMigration(cmd *cobra.Command, args []string) error {
	source, err := cmd.Flags().GetString("source")
	if err != nil {
		return err
	}
	output, err := cmd.Flags().GetString("output")
	if err != nil {
		return err
	}
	dryRun, err := cmd.Flags().GetBool("dry-run")
	if err != nil {
		return err
	}
	if cmd.Flags().Changed("retire-reporting") {
		retire, err := cmd.Flags().GetBool("retire-reporting")
		if err != nil || !retire || cmd.Flags().Changed("source") || cmd.Flags().Changed("output") || cmd.Flags().Changed("config") {
			return fmt.Errorf("use config migrate --retire-reporting with only the optional --dry-run flag")
		}
		return retireInstalledReporting(cmd, dryRun)
	}

	if source == "" {
		source = platformpaths.LegacyConfig
	}
	if output == "" {
		output = "/etc/syswarden/config"
	}

	migrator := &config.Migrator{
		SourcePath: source,
		OutputDir:  output,
		DryRun:     dryRun,
	}

	if dryRun {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "[DRY RUN] Validating migration without filesystem changes.")
	}

	if err := migrator.Run(); err != nil {
		return fmt.Errorf("[ERROR] migration failed: %w", err)
	}

	if !dryRun {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "\nConfiguration migrated successfully.")
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "New configuration: %s\n", output)
	} else {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "[DRY RUN] Migration is valid; no source or destination file was modified.")
	}
	return nil
}

// This operation only changes existing modular settings. Never let an input
// path select a backup or authorize rewriting a future activation snapshot.
func retireInstalledReporting(cmd *cobra.Command, dryRun bool) error {
	complete, err := config.ModularConfigurationComplete(configEditorRoot)
	if err != nil {
		return fmt.Errorf("inspect installed configuration before reporting retirement: %w", err)
	}
	if !complete {
		return fmt.Errorf("reporting retirement requires complete installed modular configuration")
	}
	if dryRun {
		if err := config.ReviewRetiredReportingConfiguration(configEditorRoot); err != nil {
			return fmt.Errorf("review reporting retirement: %w", err)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "[DRY RUN] Reporting retirement checks passed. No file was changed.")
		return nil
	}
	if err := readonlyConfigurationLifecyclePreflight(cmd); err != nil {
		return fmt.Errorf("reporting retirement requires resolved lifecycle state: %w", err)
	}
	if err := config.RemoveRetiredReportingConfigurationWithPreflight(cmd.Context(), configEditorRoot, func() error {
		return readonlyConfigurationLifecyclePreflight(cmd)
	}); err != nil {
		return fmt.Errorf("remove retired reporting settings: %w", err)
	}
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Reporting retirement completed. Revoke the legacy credential at its provider. Validate configuration and review activation separately.")
	return nil
}

func init() {
	rootCmd.AddCommand(migrateConfigCmd)
	configCmd.AddCommand(configMigrateCmd)
	configMigrateCmd.Flags().Bool("retire-reporting", false, "Remove retired reporting settings from installed TOML without activation")
	for _, command := range []*cobra.Command{migrateConfigCmd, configMigrateCmd} {
		command.Flags().StringP("source", "s", "", "Source config file path")
		command.Flags().StringP("output", "o", "", "Output directory")
		command.Flags().Bool("dry-run", false, "Validate migration without modifying source or destination files")
	}
}
