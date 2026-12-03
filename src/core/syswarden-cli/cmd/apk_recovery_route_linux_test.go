//go:build linux

package cmd

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/system"
)

func TestAPKRecoveryRegisteredIdentity(t *testing.T) {
	original, other := verifyNativeUpdateDebtHook, verifyAPKRecoveryOtherNativeDebtHook
	t.Cleanup(func() { verifyNativeUpdateDebtHook, verifyAPKRecoveryOtherNativeDebtHook = original, other })
	debt := errors.New("ordinary APK debt")
	verifyNativeUpdateDebtHook = func(context.Context) error { return debt }
	calls := 0
	verifyAPKRecoveryOtherNativeDebtHook = func(context.Context) error { calls++; return nil }
	for _, test := range []struct {
		path  string
		exact *cobra.Command
	}{
		{"update active recover", registeredActiveAPKRecoveryCmd},
		{"update inactive recover", registeredInactiveAPKRecoveryCmd},
	} {
		actual, _, err := rootCmd.Find(strings.Fields(test.path))
		if err != nil || actual == nil || actual != test.exact {
			t.Fatal("registered recovery identity differs", test.path, err)
		}
		before := calls
		if err := enforceNativeUpdateDebt(actual); err != nil || calls != before+1 {
			t.Fatal("exact recovery cannot reach its typed consumer", test.path, err)
		}
	}
	for _, path := range []string{"update active prepare", "update active review", "update active apply", "update inactive prepare", "update inactive review", "update inactive apply", "reload", "install", "uninstall"} {
		actual, _, err := rootCmd.Find(strings.Fields(path))
		if err != nil {
			t.Fatal(err)
		}
		before := calls
		if err := enforceNativeUpdateDebt(actual); !errors.Is(err, debt) || calls != before {
			t.Fatal("ordinary mutation escaped debt", path, err)
		}
	}
	for _, name := range []string{"active", "inactive"} {
		fake := &cobra.Command{Use: name}
		recovery := &cobra.Command{Use: "recover"}
		fake.AddCommand(recovery)
		if err := enforceNativeUpdateDebt(recovery); !errors.Is(err, debt) {
			t.Fatal("name-spoofed recovery escaped debt", name, err)
		}
	}
	// A newly constructed genuine factory result is not the registered object.
	for _, parent := range []*cobra.Command{newActiveAPKUpdateCommand(activeAPKOperations{}), newInactiveAPKUpdateCommand(inactiveAPKOperations{})} {
		recovery, _, err := parent.Find([]string{"recover"})
		if err != nil {
			t.Fatal(err)
		}
		if err := enforceNativeUpdateDebt(recovery); !errors.Is(err, debt) {
			t.Fatal("unregistered factory recovery escaped debt", err)
		}
	}
}

func TestAPKRecoveryRegisteredRootAdmission(t *testing.T) {
	for _, active := range []bool{true, false} {
		mode := map[bool]string{true: "active", false: "inactive"}[active]
		t.Run(mode, func(t *testing.T) {
			for _, scenario := range []string{"review", "typed-mode-refusal", "other-native-debt", "wireguard-debt", "removal-debt", "invalid-digest"} {
				t.Run(scenario, func(t *testing.T) {
					oldDebt, oldOther := verifyNativeUpdateDebtHook, verifyAPKRecoveryOtherNativeDebtHook
					oldWG, oldRemoval := preflightWireGuardPolicyTransition, inspectRemovalTombstone
					oldActive, oldInactive := registeredActiveAPKRecoveryCmd, registeredInactiveAPKRecoveryCmd
					t.Cleanup(func() {
						verifyNativeUpdateDebtHook, verifyAPKRecoveryOtherNativeDebtHook = oldDebt, oldOther
						preflightWireGuardPolicyTransition, inspectRemovalTombstone = oldWG, oldRemoval
						registeredActiveAPKRecoveryCmd, registeredInactiveAPKRecoveryCmd = oldActive, oldInactive
					})
					ownDebt := errors.New("own APK terminal debt")
					refused := errors.New("retained mode or independent debt refused")
					calls := []string{}
					verifyNativeUpdateDebtHook = func(context.Context) error { calls = append(calls, "ordinary-debt"); return ownDebt }
					verifyAPKRecoveryOtherNativeDebtHook = func(context.Context) error {
						calls = append(calls, "other-native-debt")
						if scenario == "other-native-debt" {
							return refused
						}
						return nil
					}
					preflightWireGuardPolicyTransition = func() error {
						calls = append(calls, "wireguard")
						if scenario == "wireguard-debt" {
							return refused
						}
						return nil
					}
					inspectRemovalTombstone = func() (bool, error) {
						calls = append(calls, "removal")
						if scenario == "removal-debt" {
							return false, refused
						}
						return false, nil
					}
					digest, review := strings.Repeat("a", 64), strings.Repeat("b", 64)
					operation := func(ctx context.Context, execution, approval string) error {
						calls = append(calls, "typed-"+mode)
						if ctx != t.Context() || execution != digest || approval != "" {
							t.Fatal("typed recovery selectors changed")
						}
						if scenario == "typed-mode-refusal" {
							return refused
						}
						return nil
					}
					var parent, recovery *cobra.Command
					if active {
						parent, recovery = newActiveAPKUpdateCommandWithRecovery(activeAPKOperations{recover: func(ctx context.Context, e, a string) (*system.APKActiveRecoveryReview, error) {
							if err := operation(ctx, e, a); err != nil {
								return nil, err
							}
							return &system.APKActiveRecoveryReview{SHA256: review, Record: []byte("{}\n"), RuntimeActivationPending: true}, nil
						}})
						registeredActiveAPKRecoveryCmd = recovery
					} else {
						parent, recovery = newInactiveAPKUpdateCommandWithRecovery(inactiveAPKOperations{recover: func(ctx context.Context, e, a string) (*system.APKInactiveRecoveryReview, error) {
							if err := operation(ctx, e, a); err != nil {
								return nil, err
							}
							return &system.APKInactiveRecoveryReview{SHA256: review, Record: []byte("{}\n")}, nil
						}})
						registeredInactiveAPKRecoveryCmd = recovery
					}
					updateCmd.AddCommand(parent)
					t.Cleanup(func() { updateCmd.RemoveCommand(parent) })
					var output bytes.Buffer
					recovery.SetOut(&output)
					recovery.SetErr(&output)
					recovery.SetContext(t.Context())
					args := []string{digest}
					if scenario == "invalid-digest" {
						args = []string{"not-a-digest"}
					}
					err := recovery.Args(recovery, args)
					if err == nil {
						err = rootCmd.PersistentPreRunE(recovery, args)
					}
					if err == nil {
						err = recovery.RunE(recovery, args)
					}
					want := []string{"other-native-debt", "wireguard", "removal", "typed-" + mode}
					switch scenario {
					case "review":
						if err != nil || !strings.Contains(output.String(), "Recovery review SHA-256: "+review) || !strings.Contains(output.String(), "No recovery performed") {
							t.Fatal("root admission did not reach exact typed review", err, output.String())
						}
					case "invalid-digest":
						want = []string{}
						if err == nil {
							t.Fatal("invalid execution admitted")
						}
					case "other-native-debt":
						want = want[:1]
					case "wireguard-debt":
						want = want[:2]
					case "removal-debt":
						want = want[:3]
					}
					if scenario != "review" && scenario != "invalid-digest" && !errors.Is(err, refused) {
						t.Fatal("typed or independent refusal lost", err)
					}
					if !reflect.DeepEqual(calls, want) {
						t.Fatal("root recovery boundary ordering changed", calls, want)
					}
				})
			}
		})
	}
}
