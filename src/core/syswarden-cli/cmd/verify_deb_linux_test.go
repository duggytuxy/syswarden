//go:build linux

package cmd

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestVerifyDEBUsesNoInstalledHostPreparation(t *testing.T) {
	registered, _, err := rootCmd.Find([]string{"verify-deb"})
	if err != nil || registered == rootCmd || registered.Parent() != rootCmd || registered.Name() != "verify-deb" {
		t.Fatal("missing independent verification command", err)
	}
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{"missing arguments", nil, "required flag"},
		{"standard input", []string{"--bundle", "/unused", "--version", "v5.00.0", "--package", "syswarden", "--archive-fd", "0"}, "separate inherited Debian archive descriptor"},
		{"standard reader", []string{"--bundle", "/unused", "--version", "v5.00.0", "--package", "syswarden", "--archive-fd", "3", "--opened-fd", "0"}, "different inherited read descriptor"},
		{"same slot", []string{"--bundle", "/unused", "--version", "v5.00.0", "--package", "syswarden", "--archive-fd", "3", "--opened-fd", "3"}, "different inherited read descriptor"},
		{"host configuration", []string{"--config", "/unused"}, "does not use host configuration"},
		{"positional path", []string{"candidate.deb"}, "unknown command"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := &cobra.Command{Use: "syswarden", SilenceErrors: true, SilenceUsage: true}
			root.PersistentPreRunE = func(*cobra.Command, []string) error {
				return errors.New("unexpected host preparation")
			}
			root.PersistentFlags().String("config", "", "test flag")
			root.AddCommand(newVerifyDEBCommand())
			var stdout bytes.Buffer
			root.SetOut(&stdout)
			root.SetArgs(append([]string{"verify-deb"}, test.args...))
			if err := root.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), test.want) || stdout.Len() != 0 {
				t.Fatalf("unexpected independent verifier outcome %v, output %q", err, stdout.String())
			}
		})
	}
}
