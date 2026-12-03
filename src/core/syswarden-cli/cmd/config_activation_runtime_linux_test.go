//go:build linux

package cmd

import (
	"context"
	"errors"
	"github.com/spf13/cobra"
	"syswarden-cli/config"
	"testing"
)

type runtimeAcceptanceCustodyFixture struct{ marked, closed int }

func (f *runtimeAcceptanceCustodyFixture) MarkApplied(context.Context) error { f.marked++; return nil }
func (f *runtimeAcceptanceCustodyFixture) Close() error                      { f.closed++; return nil }

type runtimeImageFixture struct {
	closed     int
	closeError error
}

func (f *runtimeImageFixture) SHA256() string                   { return "" }
func (f *runtimeImageFixture) Revalidate(context.Context) error { return nil }
func (f *runtimeImageFixture) Close() error                     { f.closed++; return f.closeError }

func TestConfigurationActivationLoaderOnlyNeverCreatesWholeRuntimeEvidence(t *testing.T) {
	command := &cobra.Command{Use: "reload"}
	command.Flags().Bool("no-restart", true, "inert loader-only fixture")
	owner := &runtimeAcceptanceCustodyFixture{}
	execution := &activationExecution{command: command, approval: &config.ActivationApproval{}, custody: owner, operation: "reload", phase: activationApplying, verifyAuthority: func(context.Context) error { return nil }}
	command.SetContext(context.WithValue(t.Context(), activationExecutionKey{}, execution))
	if err := markConfigurationActivationApplied(command); err != nil {
		t.Fatal(err)
	}
	if owner.marked != 0 || execution.phase != activationFinished {
		t.Fatal("loader-only execution claimed daemon application")
	}
}

func TestConfigurationActivationRequiresRuntimeCustodyAndClosesEveryHandle(t *testing.T) {
	command := &cobra.Command{Use: "install"}
	owner := &runtimeAcceptanceCustodyFixture{}
	execution := &activationExecution{command: command, approval: &config.ActivationApproval{}, custody: owner, operation: "install", phase: activationApplying, verifyAuthority: func(context.Context) error { return nil }}
	command.SetContext(context.WithValue(t.Context(), activationExecutionKey{}, execution))
	if err := markConfigurationActivationApplied(command); err == nil || owner.marked != 0 || execution.phase != activationFailed {
		t.Fatal("unobserved daemon became applied")
	}
	failure := errors.New("inert image close failed")
	image := &runtimeImageFixture{closeError: failure}
	execution.runtimeImage = image
	if err := closeConfigurationActivation(command, nil); !errors.Is(err, failure) {
		t.Fatal("image closure failure lost", err)
	}
	if owner.closed != 1 || image.closed != 1 || execution.runtimeImage != nil {
		t.Fatal("runtime custody leaked")
	}
	if err := closeConfigurationActivation(command, nil); err != nil || image.closed != 1 {
		t.Fatal("runtime image closed more than once")
	}
}
