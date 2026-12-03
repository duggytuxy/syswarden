package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"syswarden-cli/pkg/firewall"
	"syswarden-cli/pkg/system"
)

var apkSourceDirectoryCommand *cobra.Command

func init() {
	apkSourceDirectoryCommand = newAPKSourceDirectoryCommand()
	recoverRemovalCmd.AddCommand(apkSourceDirectoryCommand)
}

func exactAPKSourceDirectoryCommand(cmd *cobra.Command) bool {
	if cmd == nil || cmd != apkSourceDirectoryCommand {
		return false
	}
	seen := 0
	valid := true
	cmd.Flags().Visit(func(f *pflag.Flag) {
		switch f.Name {
		case "execution-sha256", "before-sha256", "after-sha256", "approve":
			valid = valid && inactiveAPKDigest(f.Value.String())
		case "before-root", "after-root", "installation-log", "witness":
			path := f.Value.String()
			valid = valid && path != "/" && filepath.IsAbs(path) && filepath.Clean(path) == path
		default:
			valid = false
		}
		if f.Name != "approve" {
			seen++
		}
	})
	return valid && seen == 7
}

func newAPKSourceDirectoryCommand() *cobra.Command {
	var r system.APKDirectoryHistoryRequest
	var approval string
	cmd := &cobra.Command{Use: "archive-apk-source-directories", Short: "Review three original empty source directories against two verified installation backups", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if !exactAPKSourceDirectoryCommand(cmd) || cmd.Context() == nil || cmd.Context().Value(apkOperatorRetentionContext{}) != true {
			return errors.New("historical directory disposition requires the original archived recovery CLI")
		}
		out, err := system.RecoverAPKSourceDirectories(cmd.Context(), r, approval, firewall.VerifyErasedAPKBarrierFirewall)
		if err != nil {
			return err
		}
		raw, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
		return err
	}}
	f := cmd.Flags()
	f.StringVar(&r.Execution, "execution-sha256", "", "Original closed historical APK execution SHA-256")
	f.StringVar(&r.BeforeRoot, "before-root", "", "Read-only mounted ext4 backup before installation")
	f.StringVar(&r.BeforeSHA256, "before-sha256", "", "Independent SHA-256 of the entire before image")
	f.StringVar(&r.AfterRoot, "after-root", "", "Read-only mounted ext4 backup immediately after installation")
	f.StringVar(&r.AfterSHA256, "after-sha256", "", "Independent SHA-256 of the entire after image")
	f.StringVar(&r.InstallationLog, "installation-log", "", "Absolute path of the original native transcript inside the after backup")
	f.StringVar(&r.Witness, "witness", "", "Protected signed kernel observation from the original independent installation witness")
	f.StringVar(&approval, "approve", "", "Approve this exact historical directory plan SHA-256")
	return cmd
}
