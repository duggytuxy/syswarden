//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
)

func (c *apkRemovalConfirmationInput) attachFirstHookOriginal(ctx context.Context, original *apkRemovalSupervisorOriginal, diagnostics *apkRemovalDiagnostics) error {
	if c == nil || original == nil || diagnostics == nil {
		return errors.New("APK first-hook prompt lacks original owners")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owner != c || c.failed || c.closed || c.snapshot != nil || c.guardedDiagnostics != nil || original.bootstrap == nil || original.bootstrap.original != original || !original.retained || original.stop == nil || original.stop.family != c.family || diagnostics.family != c.family || diagnostics.owner != diagnostics || c.parent != original.offer.Supervisor || c.expectedNative != original.offer.Native.Executable {
		return errors.New("APK first-hook prompt cannot adopt a foreign snapshot or diagnostics owner")
	}
	if err := attestAPKRemovalTransportedOriginal(original.snapshot, original.offer); err != nil {
		return err
	}
	fd, err := unix.FcntlInt(original.snapshot.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	c.snapshot = os.NewFile(uintptr(fd), "apk-first-hook-original-snapshot")
	c.binding, c.snapshotSHA256 = original.offer.Binding, original.offer.SnapshotSHA256
	c.guardedDiagnostics = diagnostics
	return errors.Join(c.checkPipe(), ctx.Err())
}

func (c *apkRemovalConfirmationInput) confirmFirstHook(ctx context.Context, phase *apkRemovalFirstHookTrace, expected apkRemovalConfirmationObservation) error {
	if c == nil || phase == nil || phase.owner != phase || phase.stop == nil || phase.stop.family != c.family {
		return errors.New("APK first-hook confirmation lacks the consumed original tracer phase")
	}
	c.mu.Lock()
	if c.confirmed || c.guardedDiagnostics == nil || c.failed || c.closed {
		c.mu.Unlock()
		return errors.New("APK first-hook prompt confirmation is original-owner and one-shot only")
	}
	c.confirmed = true
	c.mu.Unlock()
	actual, err := c.Observe(ctx, []string{})
	if err != nil || !reflect.DeepEqual(actual, expected) {
		return errors.Join(errors.New("APK first-hook exact prompt changed before confirmation"), err)
	}
	observed, helper, err := c.family.firstHookPhase(ctx, phase.stop, phase, nil)
	if err != nil || observed != phase || helper.PID != 0 {
		return errors.Join(errors.New("APK first-hook confirmation no longer owns the original pre-prompt phase"), err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkPipe(); err != nil {
		return err
	}
	written, err := unix.Write(int(c.write.Fd()), []byte("y\n"))
	if err != nil || written != 2 {
		c.failed = true
		return errors.Join(errors.New("APK first-hook exact confirmation was incomplete and cannot be retried"), err)
	}
	return nil
}
