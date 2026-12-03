//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"reflect"
)

// The preparation is the outside observer of four captured original roles.
// Its APK is the supervisor's child, not this observer's direct child. This
// separately typed entry retains that exact topology and actual pidfd custody;
// it cannot grant authority to an arbitrary descendant or a reopened receipt.
// It is a read-only point-in-time observation, not a native OFD owner, complete
// family/consumer guard, hook acknowledgment or recovery authorization.
func (p *apkRemovalDormantPreparation) observePretransactionInputs(ctx context.Context, inputs []apkRemovalRuntimeBinding) (result error) {
	if p == nil {
		return errors.New("APK preparation mapped runtime lacks original custody")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	defer func() {
		if result != nil {
			p.failed = true
		}
	}()
	if ctx == nil || p.closed || p.failed || p.archive == nil || p.archive.Fd() > 1<<31-1 || p.roles == nil {
		return errors.New("APK preparation mapped runtime custody is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	record, _, _, err := p.decode()
	if err != nil {
		return err
	}
	if err := validateAPKRemovalKeeperJournalRecord(record); err != nil {
		return err
	}
	digest, err := apkRemovalRuntimeBindingsDigest(inputs)
	if err != nil || digest != record.Plan.RuntimeSHA256 {
		return errors.Join(errors.New("APK preparation mapped runtime differs from its original plan"), err)
	}
	check := func() error {
		if record.Keeper.ParentPID != os.Getpid() || record.Keeper.PID == os.Getpid() ||
			record.Plan.Supervisor.ParentPID != record.Keeper.PID ||
			record.Plan.Native.ParentPID != record.Plan.Supervisor.PID ||
			record.Helper.ParentPID != record.Plan.Native.PID || record.Helper.Executable != record.Plan.Helper {
			return errors.New("APK preparation mapped runtime requires its original complete lineage")
		}
		// This also checks the entire immutable plan against the retained owner,
		// all four original live pidfds, sealed snapshot, boot and native flock.
		return p.checkRoles(ctx, record)
	}
	if err := check(); err != nil {
		return err
	}
	if _, err := observeAPKRemovalPreCommit(ctx, p.host, p.roles.snapshot, record.Plan.SnapshotSHA256, record.Plan.Original, record.Plan.Supervisor, record.Plan.Native, &record.Plan.Lock); err != nil {
		return err
	}
	hooks, err := captureAPKRemovalHooks(ctx, p.host, &record.Plan.Gate)
	if err != nil || !reflect.DeepEqual(hooks, &record.Plan.Hooks) {
		return errors.Join(errors.New("APK preparation original hook inventory changed"), err)
	}
	if err := check(); err != nil {
		return err
	}
	_, mappedErr := readAPKRemovalMappedObjects(ctx, record.Plan.Native, inputs)
	// Always revalidate the original handles and lineage after mapped reads,
	// even when the read itself refused. No partial observation is returned.
	return errors.Join(mappedErr, check(), ctx.Err())
}
