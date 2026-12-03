//go:build linux

package cmd

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/runtimecontrol"
)

type activationExecutable interface {
	SHA256() string
	Revalidate(context.Context) error
	Close() error
}

var captureCoreActivationExecutable = func(ctx context.Context) (activationExecutable, error) {
	return runtimecontrol.CaptureInstalledCore(ctx)
}

var observeActivatedCore = runtimecontrol.ObserveLoadedPolicy

// The service manager can return before the daemon reaches its synchronous
// initialization boundary. Wait only for a bounded fresh response from the
// exact retained executable and approval. No request grants mutation authority.
func verifyActivatedCore(cmd *cobra.Command) error {
	execution := configurationActivationExecution(cmd)
	if execution == nil || execution.approval == nil || execution.runtimeImage == nil {
		return errors.New("runtime acceptance requires retained candidate and approval custody")
	}
	review := execution.approval.Review()
	if review.CoreExecutableSHA256 == "" || review.CoreExecutableSHA256 != execution.runtimeImage.SHA256() {
		return errors.New("runtime executable is outside the reviewed activation")
	}
	expected := runtimecontrol.ExpectedPolicy{ApprovalSHA256: review.SHA256, PolicySHA256: review.PolicySHA256, HostSHA256: review.HostSHA256, ExecutableSHA256: review.CoreExecutableSHA256}
	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()
	var observed error
	for {
		if err := revalidateConfigurationActivation(cmd); err != nil {
			return err
		}
		if err := execution.runtimeImage.Revalidate(ctx); err != nil {
			return err
		}
		_, observed = observeActivatedCore(ctx, expected)
		if observed == nil {
			return errors.Join(revalidateConfigurationActivation(cmd), execution.runtimeImage.Revalidate(ctx))
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("core did not confirm the approved loaded policy before runtime acceptance: %w", errors.Join(ctx.Err(), observed))
		case <-timer.C:
		}
	}
}
