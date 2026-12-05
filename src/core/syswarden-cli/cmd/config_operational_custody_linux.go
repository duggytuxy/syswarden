//go:build linux

package cmd

import (
	"context"
	"errors"

	"github.com/spf13/cobra"
)

type operationalConfigurationKey struct{}

type operationalConfigurationCustody interface {
	Revalidate(context.Context) error
	Close() error
}

// Operational consumers retain existing shared approval custody. They cannot
// mark an approval applied, publish policy, or claim complete host exclusion.
// The command owns this handle through preparation and command work. Failed
// preparation or the common command-return path closes it.
type operationalConfigurationExecution struct {
	command *cobra.Command
	custody operationalConfigurationCustody
}

func retainOperationalConfiguration(cmd *cobra.Command, custody operationalConfigurationCustody, consume func(context.Context) error) (result error) {
	if custody == nil {
		return errors.New("operational configuration custody is unavailable")
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, custody.Close())
		}
	}()
	if cmd == nil || consume == nil {
		return errors.New("operational configuration requires its owning command")
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if prior, _ := ctx.Value(operationalConfigurationKey{}).(*operationalConfigurationExecution); prior != nil && prior.custody != nil {
		return errors.New("operational command already owns configuration custody")
	}
	if err := custody.Revalidate(ctx); err != nil {
		return err
	}
	if err := consume(ctx); err != nil {
		return err
	}
	if err := custody.Revalidate(ctx); err != nil {
		return err
	}
	cmd.SetContext(context.WithValue(ctx, operationalConfigurationKey{}, &operationalConfigurationExecution{command: cmd, custody: custody}))
	return nil
}

func closeOperationalConfiguration(cmd *cobra.Command, result error) error {
	if cmd == nil || cmd.Context() == nil {
		return result
	}
	execution, _ := cmd.Context().Value(operationalConfigurationKey{}).(*operationalConfigurationExecution)
	if execution == nil || execution.command != cmd || execution.custody == nil {
		return result
	}
	// Cancellation cannot release exclusion while command code is still running.
	// At command return, retain every failure and release the original owner once.
	result = errors.Join(result, cmd.Context().Err(), execution.custody.Revalidate(cmd.Context()), execution.custody.Close())
	execution.custody = nil
	return result
}

// Cobra's post-run hooks do not run after every error. Use its returned command
// to close context-owned custody after success, preparation failure, RunE or
// post-run failure. Install/reload's earlier closure remains idempotent.
func executeWithConfigurationCustody(root *cobra.Command) error {
	command, err := root.ExecuteC()
	return closeConfigurationActivation(command, err)
}
