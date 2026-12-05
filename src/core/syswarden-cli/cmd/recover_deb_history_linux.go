//go:build linux

package cmd

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"syswarden-cli/pkg/system"
)

var registeredDEBHistoryCmd *cobra.Command

func newDEBHistoryCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use: "historical-config", Short: "Review v4.10.4 generated modules against two independently verified read-only ext4 backups", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, approve, err := debHistoryOptions(cmd)
			if err != nil {
				return err
			}
			review, err := system.HistoricalDEBRemovalConfiguration(cmd.Context(), r, approve)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			for _, path := range review.Unselected {
				if _, err := fmt.Fprintf(out, "Preserved unselected archive candidate of unknown ownership: %s\n", path); err != nil {
					return err
				}
			}
			if _, err := fmt.Fprintf(out, "Before image SHA-256 %s\nAfter image SHA-256 %s\nVerified update closure %s\nVerified repair closure %s\n", review.Before, review.After, review.Update, review.Repair); err != nil {
				return err
			}
			for _, path := range review.Archive {
				if _, err := fmt.Fprintf(out, "Archive original module: %s\n", path); err != nil {
					return err
				}
			}
			for _, path := range review.Preserve {
				if _, err := fmt.Fprintf(out, "Preserve original in place: %s\n", path); err != nil {
					return err
				}
			}
			if approve != "" {
				_, err = fmt.Fprintf(out, "Verified historical archive %s and retained originals. Approved plan SHA-256 %s\n", review.ArchiveDirectory, review.PlanSHA256)
				return err
			}
			_, err = fmt.Fprintf(out, "Review both backup identities, all four archival actions and the retained originals. Repeat this command with --approve %s to apply this exact plan.\n", review.PlanSHA256)
			return err
		},
	}
	for _, flag := range []struct{ name, help string }{{"before-root", "Root of the verified pre-installation ext4 backup mounted read-only with journal replay disabled"}, {"before-sha256", "Independently verified SHA-256 of the entire before-backup block device"}, {"after-root", "Root of the verified post-installation ext4 backup mounted read-only with journal replay disabled"}, {"after-sha256", "Independently verified SHA-256 of the entire after-backup block device"}, {"publication-log", "Absolute path of the original installation transcript inside the after backup"}, {"approve", "Approve the exact review and archive only its four original generated modules"}} {
		cmd.Flags().StringArray(flag.name, nil, flag.help)
	}
	return cmd
}

func debHistoryOptions(cmd *cobra.Command) (r system.DEBHistoryRequest, approval string, result error) {
	opts := map[string]*string{"before-root": &r.BeforeRoot, "before-sha256": &r.BeforeSHA256, "after-root": &r.AfterRoot, "after-sha256": &r.AfterSHA256, "publication-log": &r.PublicationLog, "approve": &approval}
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if _, ok := opts[f.Name]; !ok {
			result = fmt.Errorf("unsupported historical configuration option --%s", f.Name)
		}
	})
	if result != nil {
		return
	}
	for name, ptr := range opts {
		if name == "approve" && !cmd.Flags().Changed(name) {
			continue
		}
		v, err := cmd.Flags().GetStringArray(name)
		if err != nil || len(v) != 1 || v[0] == "" {
			return r, approval, fmt.Errorf("supply exactly one --%s", name)
		}
		*ptr = v[0]
	}
	if !inactiveAPKDigest(r.BeforeSHA256) || !inactiveAPKDigest(r.AfterSHA256) || r.BeforeSHA256 == r.AfterSHA256 || approval != "" && !inactiveAPKDigest(approval) {
		return r, approval, errors.New("historical review requires distinct verified SHA-256 values")
	}
	for _, p := range []string{r.BeforeRoot, r.AfterRoot, r.PublicationLog} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return r, approval, errors.New("historical backup roots and transcript must be direct absolute paths")
		}
	}
	if r.BeforeRoot == r.AfterRoot {
		return r, approval, errors.New("separate historical backup mounts are required")
	}
	return
}
