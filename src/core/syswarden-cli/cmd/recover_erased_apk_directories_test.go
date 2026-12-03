package cmd

import (
	"strings"
	"testing"
)

func TestAPKSourceDirectoryCommandAcceptsOnlyCompleteOriginalRequest(t *testing.T) {
	cmd := newAPKSourceDirectoryCommand()
	original := apkSourceDirectoryCommand
	apkSourceDirectoryCommand = cmd
	defer func() { apkSourceDirectoryCommand = original }()
	digest := strings.Repeat("a", 64)
	flags := []string{"--execution-sha256", digest, "--before-sha256", digest, "--after-sha256", strings.Repeat("b", 64), "--before-root", "/backup/a", "--after-root", "/backup/b", "--witness", "/root/original-witness.json"}
	if err := cmd.ParseFlags(flags); err != nil {
		t.Fatal(err)
	}
	if exactAPKSourceDirectoryCommand(cmd) {
		t.Fatal("missing source log accepted")
	}
	if err := cmd.Flags().Set("installation-log", "/root/install.log"); err != nil {
		t.Fatal(err)
	}
	if !exactAPKSourceDirectoryCommand(cmd) {
		t.Fatal("complete review refused")
	}
	if err := cmd.Flags().Set("approve", ""); err != nil {
		t.Fatal(err)
	}
	if exactAPKSourceDirectoryCommand(cmd) {
		t.Fatal("empty explicit approval accepted")
	}
	if err := cmd.Flags().Set("approve", digest); err != nil {
		t.Fatal(err)
	}
	if !exactAPKSourceDirectoryCommand(cmd) {
		t.Fatal("exact approval refused")
	}
	cmd.Flags().Bool("competing-action", false, "test-only conflicting action")
	if err := cmd.Flags().Set("competing-action", "true"); err != nil {
		t.Fatal(err)
	}
	if exactAPKSourceDirectoryCommand(cmd) || exactAPKSourceDirectoryCommand(newAPKSourceDirectoryCommand()) {
		t.Fatal("competing command admitted")
	}
}
