//go:build linux

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeRepairDebtRefusesUnknownAndUnsafeCustody(t *testing.T) {
	for _, state := range []string{"absent", "empty", "pending", "preparation", "execution", "forged-closed", "symlink", "unsafe", "cancelled", "nil-context"} {
		t.Run(state, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "repair")
			if state != "absent" {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			ctx := t.Context()
			switch state {
			case "pending", "preparation", "execution", "forged-closed":
				name := map[string]string{"pending": "pending.json", "preparation": "preparation-review", "execution": "execution-plan.json", "forged-closed": "terminal-closed.json"}[state]
				if err := os.WriteFile(filepath.Join(path, name), []byte("{\"completed\":true}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, path+"-target"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+"-target", path); err != nil {
					t.Fatal(err)
				}
			case "unsafe":
				if err := os.Chmod(path, 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-context":
				ctx = nil
			}
			err := verifyNativeRepairDebtAt(ctx, path, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()))
			if (err == nil) != (state == "absent" || state == "empty") {
				t.Fatal("incorrect repair debt admission", state, err)
			}
			if state == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled observation continued", err)
			}
		})
	}
}
