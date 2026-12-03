//go:build linux

package cmd

import (
	"strings"
	"testing"
)

func TestDEBHistoryRequiresExactIndependentBackupSelections(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	args := []string{"--before-root", "/mnt/before", "--before-sha256", a, "--after-root", "/mnt/after", "--after-sha256", b, "--publication-log", "/private/install.log"}
	entry, rest, err := rootCmd.Find([]string{"recover-removal", "deb", "historical-config"})
	if err != nil || len(rest) != 0 || entry != registeredDEBHistoryCmd {
		t.Fatal("missing historical command")
	}
	for _, extra := range [][]string{nil, {"--approve", a}, {"--approve", a, "--approve", b}, {"--before-root", "/mnt/before"}, {"--publication-log", "/other"}} {
		cmd := newDEBHistoryCommand()
		if err := cmd.ParseFlags(append(append([]string{}, args...), extra...)); err != nil {
			t.Fatal(err)
		}
		_, _, err := debHistoryOptions(cmd)
		if (err == nil) != (len(extra) == 0 || len(extra) == 2 && extra[0] == "--approve") {
			t.Fatal(extra, err)
		}
	}
}
