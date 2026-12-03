//go:build linux

package cmd

import (
	"context"
	"errors"
	"github.com/spf13/cobra"
	"testing"
)

type commandCustodyFixture struct {
	closed   int
	closeErr error
}

func (owner *commandCustodyFixture) MarkApplied(context.Context) error { return nil }
func (owner *commandCustodyFixture) Close() error                      { owner.closed++; return owner.closeErr }

func TestActivationCommandReleasesCustodyOnEveryApplicationExit(t *testing.T) {
	for _, command := range []*cobra.Command{installCmd, reloadCmd, configActivateCmd} {
		t.Run(command.Name(), func(t *testing.T) {
			previous := preflightWireGuardPolicyTransition
			t.Cleanup(func() { preflightWireGuardPolicyTransition = previous })
			refused := errors.New("owned application refusal")
			preflightWireGuardPolicyTransition = func() error { return refused }
			execution := fixtureActivationExecution(t, command, func(context.Context) error { return nil }, nil)
			owner := &commandCustodyFixture{}
			execution.custody = owner
			if err := command.RunE(command, nil); !errors.Is(err, refused) {
				t.Fatal("original refusal lost", err)
			}
			if owner.closed != 1 || execution.custody != nil || execution.phase != activationFailed {
				t.Fatal("failed application retained usable custody")
			}
		})
	}
}

func TestActivationCommandClosurePreservesAllErrorsAndCannotReplay(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failed"}[failed], func(t *testing.T) {
			command := &cobra.Command{Use: "activation-test"}
			execution := fixtureActivationExecution(t, command, func(context.Context) error { return nil }, nil)
			closeErr := errors.New("custody close failed")
			original := errors.New("application failed")
			owner := &commandCustodyFixture{closeErr: closeErr}
			execution.custody = owner
			var cause error
			if failed {
				cause = original
			}
			err := closeConfigurationActivation(command, cause)
			if !errors.Is(err, closeErr) || failed && !errors.Is(err, original) {
				t.Fatal("closure discarded failure", err)
			}
			if owner.closed != 1 || execution.phase != activationFailed || execution.custody != nil {
				t.Fatal("failed closure retained authority")
			}
			if err := closeConfigurationActivation(command, nil); err != nil || owner.closed != 1 {
				t.Fatal("closure repeated resource release", err)
			}
			if err := revalidateConfigurationActivation(command); err == nil {
				t.Fatal("closed failed command replayed authority")
			}
		})
	}
}

func TestActivationRootPreparationFailureReleasesCommandCustody(t *testing.T) {
	previous := refusePendingModuleEditHook
	t.Cleanup(func() { refusePendingModuleEditHook = previous })
	refused := errors.New("unresolved configuration transaction")
	refusePendingModuleEditHook = func() error { return refused }
	execution := fixtureActivationExecution(t, configActivateCmd, func(context.Context) error { return nil }, nil)
	owner := &commandCustodyFixture{}
	execution.custody = owner
	if err := rootCmd.PersistentPreRunE(configActivateCmd, nil); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if owner.closed != 1 || execution.custody != nil || execution.phase != activationFailed {
		t.Fatal("root preparation leaked command custody")
	}
}

func TestActivationClosureRequiresCompletedOperation(t *testing.T) {
	for _, phase := range []configurationActivationPhase{activationPrepared, activationRecovering, activationReady, activationApplying, activationFinished} {
		command := &cobra.Command{Use: "activation-test"}
		execution := fixtureActivationExecution(t, command, func(context.Context) error { return nil }, nil)
		owner := &commandCustodyFixture{}
		execution.custody = owner
		execution.phase = phase
		err := closeConfigurationActivation(command, nil)
		if (err == nil) != (phase == activationFinished) {
			t.Fatal("operation completion was inferred from a nil return", phase, err)
		}
		if owner.closed != 1 || execution.custody != nil {
			t.Fatal("command closure leaked custody")
		}
		if err := revalidateConfigurationActivation(command); err == nil {
			t.Fatal("closed operation replayed authority")
		}
	}
}
