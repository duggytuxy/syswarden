//go:build linux

package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestNativeUpdateDebtGuardsMutationBeforeHostPreparation(t *testing.T) {
	original, originalAPK := verifyNativeUpdateDebtHook, verifyAPKRemovalDebtHook
	verifyAPKRemovalDebtHook = func(context.Context) error { return nil }
	t.Cleanup(func() { verifyNativeUpdateDebtHook, verifyAPKRemovalDebtHook = original, originalAPK })
	refused := errors.New("incomplete native transaction")
	calls := 0
	verifyNativeUpdateDebtHook = func(context.Context) error { calls++; return refused }
	for _, path := range []string{"reload", "install", "uninstall", "prepare-package-removal", "config activate", "update native prepare", "update native review", "update native apply", "update native rpm-rescue apply", "update active prepare", "ssh-policy activate", "ssh-policy restore-accepted"} {
		cmd, _, err := rootCmd.Find(strings.Fields(path))
		if err != nil {
			t.Fatal(path, err)
		}
		before := calls
		if err := enforceNativeUpdateDebt(cmd); !errors.Is(err, refused) || calls != before+1 {
			t.Fatal("mutation escaped native debt", path, err)
		}
	}
	for _, path := range []string{"manual", "config validate", "ssh-policy plan", "update native recover"} {
		cmd, _, err := rootCmd.Find(strings.Fields(path))
		if err != nil {
			t.Fatal(path, err)
		}
		before := calls
		if err := enforceNativeUpdateDebt(cmd); err != nil || calls != before {
			t.Fatal("inspection or exact recovery unavailable", path, err)
		}
	}
	impostor := &cobra.Command{Use: "native"}
	recovery := &cobra.Command{Use: "recover"}
	impostor.AddCommand(recovery)
	if err := enforceNativeUpdateDebt(recovery); !errors.Is(err, refused) {
		t.Fatal("unrelated recovery command bypassed debt", err)
	}
}

func TestErasedAPKRetentionSelectionCannotAuthorizeAnotherRecovery(t *testing.T) {
	digest := strings.Repeat("a", 64)
	original := registeredOperatorRetention
	t.Cleanup(func() { registeredOperatorRetention = original })
	for _, tc := range []struct {
		args     []string
		admitted bool
	}{
		{[]string{"--retain-operator-config"}, true},
		{[]string{"--retain-operator-config", "--apply", "--plan-sha256", digest}, true},
		{[]string{"--retain-operator-config", "--apply"}, false},
		{[]string{"--retain-operator-config", "--retire-legacy-cron"}, false},
		{[]string{"--retain-operator-config", "--confirm-exclusive-launchers=false"}, false},
		{[]string{"--retain-operator-config=false"}, false},
		{[]string{"--retain-operator-config", "--plan-sha256", digest}, false},
		{[]string{"--retain-operator-config", "--apply", "--plan-sha256", "invalid"}, false},
	} {
		cmd := newRecoverRemovalCommand()
		if err := cmd.ParseFlags(tc.args); err != nil {
			t.Fatal(err)
		}
		if apkOperatorRetentionCommand(cmd) {
			t.Fatal("unregistered command admitted")
		}
		registeredOperatorRetention = cmd
		if got := apkOperatorRetentionCommand(cmd); got != tc.admitted {
			t.Fatalf("%v: %v", tc.args, got)
		}
	}
}

func TestInstalledAPKRetentionRetryRequiresExactCommandAndExecutable(t *testing.T) {
	original := registeredAPKPackagePreparation
	defer func() { registeredAPKPackagePreparation = original }()
	for _, variant := range []string{"original", "archived-cli", "same-name", "other-action", "payload-retention", "extra-flag"} {
		t.Run(variant, func(t *testing.T) {
			current := &cobra.Command{Use: "prepare-package-removal"}
			registeredAPKPackagePreparation = current
			executable := "/opt/syswarden/bin/syswarden-cli"
			current.Flags().Bool("retain-apk-payload", false, "")
			current.Flags().String("config", "", "")
			switch variant {
			case "archived-cli":
				executable = "/var/backups/syswarden-retired-v1/apk-payload-review/bin/syswarden-cli"
			case "same-name":
				current = &cobra.Command{Use: "prepare-package-removal"}
			case "other-action":
				current = &cobra.Command{Use: "uninstall"}
			case "payload-retention":
				if err := current.ParseFlags([]string{"--retain-apk-payload"}); err != nil {
					t.Fatal(err)
				}
			case "extra-flag":
				if err := current.ParseFlags([]string{"--config", "/tmp/other"}); err != nil {
					t.Fatal(err)
				}
			}
			if installedAPKRetentionRetry(current, executable) != (variant == "original") {
				t.Fatal("unexpected installed APK retry scope")
			}
		})
	}
}

func TestRPMRescueColdInspectionRemainsReadOnlyWithNativeDebt(t *testing.T) {
	original, originalAPK := verifyNativeUpdateDebtHook, verifyAPKRemovalDebtHook
	t.Cleanup(func() { verifyNativeUpdateDebtHook, verifyAPKRemovalDebtHook = original, originalAPK })
	reject := func(context.Context) error { return errors.New("pending native journal") }
	verifyNativeUpdateDebtHook, verifyAPKRemovalDebtHook = reject, reject
	for _, name := range []string{"prepare", "verify-scope", "verify-return"} {
		cmd, _, err := rootCmd.Find([]string{"update", "native", "rpm-rescue", name})
		if err != nil || cmd.Parent() != registeredRPMRescueGroup {
			t.Fatal(name, err)
		}
		if err := rootCmd.PersistentPreRunE(cmd, nil); err != nil {
			t.Fatal("read-only RPM rescue entry ran startup recovery", name, err)
		}
	}
	if registeredRPMRescueReads[&cobra.Command{Use: "verify-return"}] {
		t.Fatal("unregistered lookalike received read-only RPM status")
	}
	if err := rootCmd.PersistentPreRunE(registeredRPMRescueApply, nil); err == nil {
		t.Fatal("mutating RPM rescue entry skipped an unrelated pending journal")
	}
}
