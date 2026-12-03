//go:build linux

package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"syswarden-cli/config"
	"syswarden-cli/pkg/system"
)

func TestAPKHookDirectoryReleaseCommandAndSelectedDebt(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, a := range [][]string{{"--execution-sha256", digest}, {"--execution-sha256", digest, "--approve", digest}, {}, {"--execution-sha256", digest, "--approve", ""}, {"--execution-sha256", digest, "extra"}, {"--execution-sha256", digest, "--config", "custom"}} {
		called := false
		cmd := newAPKHookDirectoryReleaseCommand(func(_ context.Context, got, approval string) (system.APKHookDirectoryRelease, error) {
			called = true
			if got != digest || approval != "" && approval != digest {
				t.Fatal(got, approval)
			}
			return system.APKHookDirectoryRelease{Plan: config.APKHookMarkerReleasePlan{Schema: config.APKHookMarkerReleaseSchema, ExecutionSHA256: digest}, ApprovalSHA256: digest}, nil
		})
		cmd.Flags().String("config", "", "")
		cmd.SetArgs(a)
		err := cmd.ExecuteContext(t.Context())
		want := len(a) == 2 || len(a) == 4 && a[2] == "--approve" && a[3] == digest
		if called != want || (err == nil) != want {
			t.Fatal(a, called, err)
		}
	}
	debt, ordinary := errors.New("other native debt"), errors.New("ordinary APK debt")
	oldOther, oldRemoval := verifyAPKRecoveryOtherNativeDebtHook, verifyAPKRemovalDebtHook
	t.Cleanup(func() { verifyAPKRecoveryOtherNativeDebtHook, verifyAPKRemovalDebtHook = oldOther, oldRemoval })
	verifyAPKRecoveryOtherNativeDebtHook = func(context.Context) error { return debt }
	verifyAPKRemovalDebtHook = func(context.Context) error { return ordinary }
	got, _, err := rootCmd.Find([]string{"recover-removal", "apk", "finish-hook-directory"})
	if err != nil || got != registeredAPKHookDirectoryRelease || !errors.Is(rootCmd.PersistentPreRunE(got, nil), debt) {
		t.Fatal("exact archived command cannot reach its isolated debt check", err)
	}
	if err := enforceNativeUpdateDebt(&cobra.Command{Use: "finish-hook-directory"}); !errors.Is(err, ordinary) {
		t.Fatal("unregistered command used the release exception", err)
	}
}
