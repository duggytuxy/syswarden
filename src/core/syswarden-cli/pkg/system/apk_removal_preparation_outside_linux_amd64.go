//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func restoreAPKRemovalPreparation(c *apkRemovalConsumerCustody, intent *apkRemovalPreparationIntent) error {
	if intent == nil || intent.owner != intent {
		return errors.New("APK preparation restoration requires its original invocation")
	}
	cleanup, cancel, err := apkRemovalPreparationRestoreContext(intent.record)
	if err != nil {
		return err
	}
	defer cancel()
	return c.RestorePreparationBeforeAbort(cleanup, intent)
}

// This continuation is selected only by the real preparation invocation's
// separately discriminated exec envelope. It uses the same original lifetime
// and cleanup implementation as the guarded source route. Confirmation is
// limited to the held first-hook phase; hook ACK and erasure stay forbidden.
func runAPKRemovalPreparationOutsideRole(ctx context.Context) (result error) {
	b, err := receiveAPKRemovalSourceExec(ctx)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, b.Close()) }()
	if b.source.preparation == nil || b.packet.Schema != apkRemovalPreparationSourceExecSchema {
		return errors.New("APK preparation outside requires its original explicit invocation")
	}
	lifetime, cancel, err := apkRemovalPreparationRoleContext(ctx, ctx, &b.source.preparation.record)
	if err != nil {
		return err
	}
	defer cancel()
	ctx = lifetime
	backup := filepath.Join(apkRemovalSourceBackupParent, b.packet.BackupLeaf)
	launch, launchErr := startAPKRemovalOutsideKeeper(ctx, b.source)
	if launchErr == nil {
		launchErr = launch.Prepare(ctx)
	}
	if launch != nil {
		for {
			cleanup, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			closeErr := launch.AbortAndClose(cleanup)
			cancel()
			launch.state.mu.Lock()
			closed := launch.state.owner == launch && launch.state.closed
			launch.state.mu.Unlock()
			if closed {
				result = errors.Join(result, closeErr)
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if launchErr != nil || result != nil {
		return errors.Join(result, launchErr, fmt.Errorf("APK preparation did not complete; retain private backup %s and any reported preparation debt", backup))
	}
	r := launch.state.preparation
	if r == nil || r.failed || r.pending != nil || !r.consumed || r.response.Scope == nil {
		return errors.New("APK preparation closed without a complete original result")
	}
	raw, digest, err := r.response.Scope.canonical()
	if err != nil {
		return err
	}
	if _, err := fmt.Fprint(os.Stdout, string(raw)); err != nil {
		return err
	}
	if r.response.Status == "assessed" {
		_, err = fmt.Fprintf(os.Stdout, "Preparation scope SHA-256: %s\nNo executable modes changed. Scope %s is review data for image fencing, the original first-hook stop, and exact restoration. Apply requires this exact approval and fresh original custody; existing preparation or retirement state is refused.\nRetained private source backup: %s\n", digest, digest, backup)
	} else if r.response.Status == "restored" {
		_, err = fmt.Fprintf(os.Stdout, "Temporary execution fencing, the original first-hook stop, and exact restoration completed for scope %s. The native transaction was aborted and reaped, and the exact owned gate and protocol namespace were removed. No hook acknowledgment, package erasure or complete uninstall occurred.\nRetained private source backup: %s\n", digest, backup)
	} else {
		return errors.New("APK preparation has no successful bounded outcome")
	}
	return err
}
