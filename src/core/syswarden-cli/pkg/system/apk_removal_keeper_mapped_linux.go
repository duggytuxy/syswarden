//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"reflect"
)

// The keeper is the supervisor's parent, not the native process's direct
// parent. This entry is used only inside the serialized keeper Revalidate,
// while its failure latch is set. It observes the exact original lineage and
// native lock owner; it grants no handoff, hook ACK or mutation authority.
func (c *apkRemovalPretransactionKeeper) observeKeeperInputs(ctx context.Context) error {
	if err := c.checkMappedLineage(ctx); err != nil {
		return err
	}
	if _, err := observeAPKRemovalPreCommit(ctx, c.host, c.snapshot, c.plan.SnapshotSHA256, c.plan.Original, c.plan.Supervisor, c.plan.Native, &c.plan.Lock); err != nil {
		return err
	}
	hooks, err := captureAPKRemovalHooks(ctx, c.host, &c.plan.Gate)
	if err != nil || !reflect.DeepEqual(hooks, &c.plan.Hooks) {
		return errors.Join(errors.New("APK keeper original hook inventory changed"), err)
	}
	if err := c.startup.Revalidate(ctx); err != nil {
		return err
	}
	if err := c.checkMappedLineage(ctx); err != nil {
		return err
	}
	_, mappedErr := readAPKRemovalMappedObjects(ctx, c.plan.Native, c.inputs)
	// Even refused mapped reads must end with an actual original-handle and
	// native-OFD check. A pathname read never replaces denied map_files access.
	return errors.Join(mappedErr, c.startup.Revalidate(ctx), c.checkMappedLineage(ctx), ctx.Err())
}

func (c *apkRemovalPretransactionKeeper) checkMappedLineage(ctx context.Context) error {
	if c == nil || ctx == nil || c.closed || c.keeperHandle == nil || len(c.handles) != 3 || c.lock == nil || c.snapshot == nil || c.keeper.PID != os.Getpid() {
		return errors.New("APK keeper mapped runtime lacks original custody")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateAPKRemovalKeeperJournalRecord(apkRemovalKeeperJournalRecord{Schema: apkRemovalKeeperJournalSchema, Plan: c.plan, Keeper: c.keeper, Helper: c.helper}); err != nil {
		return err
	}
	digest, err := apkRemovalBarrierPlanDigest(c.plan)
	if err != nil || digest != c.digest {
		return errors.Join(errors.New("APK keeper mapped runtime plan changed"), err)
	}
	if err := attestAPKRemovalPretransactionStartup(c.host, c.plan, c.inputs, c.startup); err != nil {
		return err
	}
	if err := validateAPKRemovalProcessHandle(ctx, c.keeperHandle, c.keeper); err != nil {
		return err
	}
	for i, role := range []apkNativeProcess{c.plan.Supervisor, c.plan.Native, c.helper} {
		if err := validateAPKRemovalProcessHandle(ctx, c.handles[i], role); err != nil {
			return err
		}
	}
	if _, err := c.lock.Observe(ctx, false); err != nil {
		return err
	}
	return ctx.Err()
}
