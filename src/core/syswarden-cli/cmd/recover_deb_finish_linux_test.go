//go:build linux

package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/system"
)

func TestDEBRemovalFinishCommandArguments(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name                 string
		args                 []string
		inspect, apply, fail bool
	}{
		{"review", nil, true, false, false}, {"approved", []string{"--approve", digest}, false, true, false},
		{"explicit empty", []string{"--approve="}, false, false, true},
		{"uppercase", []string{"--approve", strings.ToUpper(digest)}, false, false, true},
		{"repeated", []string{"--approve", digest, "--approve", digest}, false, false, true},
		{"argument", []string{"syswarden-base"}, false, false, true},
		{"historical apply", []string{"--apply"}, false, false, true},
		{"alternate config", []string{"--config", "/elsewhere"}, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var inspected, applied bool
			cmd := newDEBRemovalFinishCommand(func(ctx context.Context) (system.NativeDEBRemovalReview, error) {
				inspected = true
				return system.NativeDEBRemovalReview{Package: "syswarden-base", Version: "5.00.1", Action: "Verify the original", BarrierLocation: "retired", ArchiveSHA256: digest, StatusSHA256: digest, ApprovalSHA256: digest}, nil
			}, func(ctx context.Context, got string) error {
				if ctx == nil || got != digest {
					t.Fatal("unbound actual approval", got)
				}
				applied = true
				return nil
			})
			root := &cobra.Command{Use: "syswarden", SilenceUsage: true, SilenceErrors: true}
			root.PersistentFlags().String("config", "", "Alternate configuration")
			var output bytes.Buffer
			root.SetOut(&output)
			root.SetErr(&output)
			root.AddCommand(cmd)
			root.SetArgs(append([]string{"finish"}, tc.args...))
			err := root.ExecuteContext(t.Context())
			if (err != nil) != tc.fail || inspected != tc.inspect || applied != tc.apply {
				t.Fatalf("inspect=%v applied=%v err=%v", inspected, applied, err)
			}
			if inspected && (!strings.Contains(output.String(), "syswarden-base 5.00.1") || !strings.Contains(output.String(), "Verify the original") || !strings.Contains(output.String(), "--approve "+digest)) {
				t.Fatal(output.String())
			}
		})
	}
}

func TestDEBRemovalFinishPreservesOtherDebtBeforeConfiguration(t *testing.T) {
	cmd, rest, err := rootCmd.Find([]string{"recover-removal", "deb", "finish"})
	if err != nil || len(rest) != 0 || cmd != registeredDEBRemovalFinishCmd {
		t.Fatal("Debian finish route missing", err, rest)
	}
	oldAPK, oldNative, oldWG := verifyAPKRemovalDebtHook, verifyNativeUpdateDebtHook, preflightWireGuardPolicyTransition
	oldInit, oldFW := initConfigHook, recoverPendingFirewallTransactionHook
	t.Cleanup(func() {
		verifyAPKRemovalDebtHook, verifyNativeUpdateDebtHook, preflightWireGuardPolicyTransition = oldAPK, oldNative, oldWG
		initConfigHook, recoverPendingFirewallTransactionHook = oldInit, oldFW
	})
	initConfigHook = func() { t.Fatal("Debian finish entered configuration initialization") }
	recoverPendingFirewallTransactionHook = func() error { t.Fatal("Debian finish entered firewall recovery"); return nil }
	debt := errors.New("other native debt")
	var apk, native, wg int
	verifyAPKRemovalDebtHook = func(context.Context) error { apk++; return debt }
	verifyNativeUpdateDebtHook = func(context.Context) error { native++; return nil }
	preflightWireGuardPolicyTransition = func() error { wg++; return debt }
	for _, c := range []*cobra.Command{cmd, recoverRemovalCmd, &cobra.Command{Use: "finish"}} {
		if err := rootCmd.PersistentPreRunE(c, nil); !errors.Is(err, debt) {
			t.Fatalf("unexpected APK gate on %s: %v", c.Name(), err)
		}
	}
	if apk != 3 || native != 0 || wg != 0 {
		t.Fatalf("wrong debt checks %d %d %d", apk, native, wg)
	}
	if err := rootCmd.PersistentPreRunE(registeredAPKRemovalInspectionCmd, nil); err != nil || apk != 3 {
		t.Fatal("ordinary APK inspection changed", err)
	}
	verifyAPKRemovalDebtHook = func(context.Context) error { apk++; return nil }
	verifyNativeUpdateDebtHook = func(context.Context) error { native++; return debt }
	if err := rootCmd.PersistentPreRunE(cmd, nil); !errors.Is(err, debt) || wg != 0 {
		t.Fatal("native recovery debt bypassed", err)
	}
	verifyNativeUpdateDebtHook = func(context.Context) error { native++; return nil }
	if err := rootCmd.PersistentPreRunE(cmd, nil); err != nil || wg != 0 {
		t.Fatal("read-only review called mutation preflight", err)
	}
	flag := cmd.Flags().Lookup("approve")
	prior := flag.Changed
	t.Cleanup(func() { flag.Changed = prior; _ = flag.Value.(interface{ Replace([]string) error }).Replace(nil) })
	if err := cmd.Flags().Set("approve", strings.Repeat("f", 64)); err != nil {
		t.Fatal(err)
	}
	if err := rootCmd.PersistentPreRunE(cmd, nil); !errors.Is(err, debt) || wg != 1 {
		t.Fatal("mutation escaped pending WireGuard recovery", err)
	}
}
