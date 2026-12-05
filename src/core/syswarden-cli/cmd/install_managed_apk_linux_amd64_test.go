//go:build linux && amd64

package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestAPKManagedInstallHasIndependentPreRun(t *testing.T) {
	cmd, _, err := rootCmd.Find([]string{"install", "native-apk"})
	if err != nil || cmd.Parent() != installCmd || cmd.Name() != "native-apk" || cmd.PersistentPreRunE == nil {
		t.Fatal("managed installation route lacks its independent pre-run", err)
	}
	if cmd.Args(cmd, []string{"additional"}) == nil {
		t.Fatal("unexpected arguments accepted")
	}
	synthetic := &cobra.Command{Use: "test-root", SilenceErrors: true, SilenceUsage: true, PersistentPreRunE: func(*cobra.Command, []string) error {
		t.Fatal("bootstrap route inherited host initialization")
		return nil
	}}
	// Add the copy under an isolated command tree to exercise Cobra dispatch.
	leaf := *cmd
	synthetic.AddCommand(&leaf)
	synthetic.SetArgs([]string{"native-apk"})
	err = synthetic.Execute()
	if err == nil || !strings.Contains(err.Error(), "native-apk requires") {
		t.Fatal("bootstrap route accepted incomplete arguments", err)
	}
}
