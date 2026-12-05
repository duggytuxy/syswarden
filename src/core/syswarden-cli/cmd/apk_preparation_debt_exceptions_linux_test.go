//go:build linux

package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestAPKPreparationDebtPreservesExactReadOnlyEntries(t *testing.T) {
	original := verifyAPKRemovalDebtHook
	t.Cleanup(func() { verifyAPKRemovalDebtHook = original })
	refused := errors.New("retained APK preparation catalog is incomplete")
	calls := 0
	verifyAPKRemovalDebtHook = func(context.Context) error { calls++; return refused }
	rootCmd.InitDefaultHelpCmd()
	rootCmd.InitDefaultCompletionCmd()
	for _, path := range []string{"", "manual", "help", "completion", "completion bash", "config validate", "config-get", "ssh-policy plan", "recover-removal apk"} {
		command, _, err := rootCmd.Find(strings.Fields(path))
		if err != nil {
			t.Fatal(path, err)
		}
		before := calls
		if err := enforceNativeUpdateDebt(command); err != nil || calls != before {
			t.Fatal("read-only entry became unavailable during preparation debt", path, err)
		}
	}
	for _, path := range []string{"install", "reload", "uninstall", "prepare-package-removal", "prepare-apk-removal assess", "prepare-apk-removal apply", "repair native recover", "update native recover", "ssh-policy activate"} {
		command, _, err := rootCmd.Find(strings.Fields(path))
		if err != nil {
			t.Fatal(path, err)
		}
		before := calls
		if err := enforceNativeUpdateDebt(command); !errors.Is(err, refused) || calls != before+1 {
			t.Fatal("operational entry escaped preparation debt", path, err)
		}
	}
	for _, command := range []*cobra.Command{{Use: "manual"}, {Use: "apk"}, {Use: "completion"}} {
		if err := enforceNativeUpdateDebt(command); !errors.Is(err, refused) {
			t.Fatal("named copy acquired a read-only exception", err)
		}
	}
}
