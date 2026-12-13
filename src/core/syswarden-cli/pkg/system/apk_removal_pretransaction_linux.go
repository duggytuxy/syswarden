//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
)

// The keeper owns the original native lock description. The outside observer
// below owns only process handles and recovery evidence, so losing this keeper
// cannot be concealed by an outside duplicate of the native lock.
//
// Construction takes startup custody only on success. The caller must already
// have retained that same custody before native exec. The returned keeper has
// no hook acknowledgment method. Its original roles must be reaped before its
// resources can be released, including after a failed readiness attempt.
type apkRemovalPretransactionKeeper struct {
	host                 string
	plan                 apkRemovalBarrierPlan
	digest               string
	keeper, helper       apkNativeProcess
	keeperHandle         *os.File
	startup              *apkRemovalStartupCustody
	lock                 *apkRemovalNativeLockCustody
	snapshot             *os.File
	handles              []*os.File
	inputs               []apkRemovalRuntimeBinding
	sent, failed, closed bool
}

func holdAPKRemovalPretransaction(ctx context.Context, host string, plan apkRemovalBarrierPlan, snapshot *os.File, inputs []apkRemovalRuntimeBinding, startup *apkRemovalStartupCustody, helper apkNativeProcess, handles []*os.File) (_ *apkRemovalPretransactionKeeper, result error) {
	if ctx == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host || len(handles) != 3 || snapshot == nil {
		return nil, errors.New("APK pretransaction keeper requires original live inputs")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	digest, err := apkRemovalBarrierPlanDigest(plan)
	if err != nil {
		return nil, err
	}
	if err := attestAPKRemovalPretransactionStartup(host, plan, inputs, startup); err != nil {
		return nil, err
	}
	keeper, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, err
	}
	if err := validateAPKRemovalKeeperJournalRecord(apkRemovalKeeperJournalRecord{Schema: apkRemovalKeeperJournalSchema, Plan: plan, Keeper: keeper, Helper: helper}); err != nil {
		return nil, err
	}
	c := &apkRemovalPretransactionKeeper{host: host, digest: digest, keeper: keeper, helper: helper, inputs: append([]apkRemovalRuntimeBinding(nil), inputs...)}
	defer func() {
		if result != nil {
			// The caller still owns startup and its original role handles. Drop
			// only the additional references captured by this failed constructor.
			result = errors.Join(result, c.closeReferences(false))
		}
	}()
	keeperFD, err := unix.PidfdOpen(keeper.PID, 0)
	if err != nil {
		return nil, err
	}
	c.keeperHandle = os.NewFile(uintptr(keeperFD), "apk-pretransaction-original-keeper")
	if err = validateAPKRemovalProcessHandle(ctx, c.keeperHandle, keeper); err != nil {
		return nil, err
	}
	raw, err := apkExecutionJSON(plan)
	if err != nil {
		return nil, err
	}
	if err = decodeAPKTransitionJSON(raw, &c.plan); err != nil {
		return nil, err
	}
	for i, role := range []apkNativeProcess{plan.Supervisor, plan.Native, helper} {
		handle, err := duplicateAPKRemovalProcessHandle(ctx, handles[i], role)
		if err != nil {
			return nil, err
		}
		c.handles = append(c.handles, handle)
	}
	if snapshot.Fd() > 1<<31-1 {
		return nil, errors.New("APK pretransaction original snapshot is closed")
	}
	fd, err := unix.FcntlInt(snapshot.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	c.snapshot = os.NewFile(uintptr(fd), "apk-pretransaction-original")
	c.lock, err = holdAPKRemovalDescendantLock(ctx, host, plan.Supervisor, c.handles[0], plan.Native, c.handles[1], &c.plan.Lock)
	if err != nil {
		return nil, err
	}
	c.startup = startup
	if err = c.Revalidate(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

func attestAPKRemovalPretransactionStartup(host string, plan apkRemovalBarrierPlan, inputs []apkRemovalRuntimeBinding, startup *apkRemovalStartupCustody) error {
	profile, err := bindAPKRemovalRuntimeProfile(inputs)
	if err != nil {
		return err
	}
	if startup == nil || startup.loader == nil || startup.loader.root != host || startup.proof.Profile != profile || plan.RuntimeSHA256 != profile.InputsSHA256 || !validSHA256(plan.StartupSHA256) || startup.proof.InputsSHA256 != plan.StartupSHA256 {
		return errors.New("APK pretransaction lacks the original retained runtime and startup custody")
	}
	return nil
}

func (c *apkRemovalPretransactionKeeper) Revalidate(ctx context.Context) (result error) {
	if c == nil || c.closed || c.failed || ctx == nil || c.lock == nil || c.snapshot == nil || len(c.handles) != 3 {
		return errors.New("APK pretransaction keeper custody is unavailable or refused")
	}
	c.failed = true
	defer func() {
		if result == nil {
			c.failed = false
		}
	}()
	if err := attestAPKRemovalPretransactionStartup(c.host, c.plan, c.inputs, c.startup); err != nil {
		return err
	}
	if err := c.startup.Revalidate(ctx); err != nil {
		return err
	}
	current, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || current != c.keeper {
		return errors.Join(errors.New("APK pretransaction keeper identity changed"), err)
	}
	digest, err := apkRemovalBarrierPlanDigest(c.plan)
	if err != nil || digest != c.digest {
		return errors.Join(errors.New("APK pretransaction original plan changed"), err)
	}
	for i, role := range []apkNativeProcess{c.plan.Supervisor, c.plan.Native, c.helper} {
		if err := validateAPKRemovalProcessHandle(ctx, c.handles[i], role); err != nil {
			return err
		}
	}
	if _, err := c.lock.Observe(ctx, false); err != nil {
		return err
	}
	// The typed observation finishes with full startup validation followed by
	// exact original pidfd and native-OFD checks. Do not put another hash sweep
	// after that final live-custody boundary.
	return c.observeKeeperInputs(ctx)
}

// This is the keeper's sole readiness send. The existing credential-bearing
// protocol transfers only the three original descendant pidfds. Readiness is
// not permission to release the hook: the outside observer must next retain
// authenticated originals, and whole-operation admission remains separate.
func (c *apkRemovalPretransactionKeeper) SendHandoff(ctx context.Context, socket *os.File) error {
	if c == nil || c.sent {
		return errors.New("APK pretransaction keeper readiness was already attempted")
	}
	c.sent = true
	if err := c.Revalidate(ctx); err != nil {
		return err
	}
	if err := sendAPKRemovalKeeperHandoff(ctx, socket, c.plan, c.helper, c.handles); err != nil {
		c.failed = true
		return err
	}
	return c.Revalidate(ctx)
}

// Refuse early release even after validation failure. Once all original roles
// are kernel-reaped, close references while preserving any final validation
// failure. This proves resource closure only, never native or product success.
// Cancellation preserves custody. The coordinator must reap its exact roles
// and retry resource closure with a fresh bounded cleanup context; it must not
// retry readiness or erase the outside observer's durable recovery evidence.
func (c *apkRemovalPretransactionKeeper) CloseAfterReaping(ctx context.Context) error {
	if c == nil || c.closed {
		return nil
	}
	if ctx == nil || len(c.handles) != 3 {
		return errors.New("APK pretransaction closure lacks original role custody")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, handle := range c.handles {
		reaped, err := apkRemovalOriginalProcessReaped(ctx, handle)
		if err != nil || !reaped {
			return errors.Join(errors.New("APK pretransaction cannot release custody before original-role reaping"), err)
		}
	}
	_, lockErr := c.lock.Observe(ctx, true)
	startupErr := c.startup.Revalidate(ctx)
	return errors.Join(lockErr, startupErr, c.closeReferences(true))
}

func (c *apkRemovalPretransactionKeeper) closeReferences(startup bool) error {
	c.closed = true
	var result error
	for _, handle := range c.handles {
		result = errors.Join(result, handle.Close())
	}
	if c.snapshot != nil {
		result = errors.Join(result, c.snapshot.Close())
	}
	if c.keeperHandle != nil {
		result = errors.Join(result, c.keeperHandle.Close())
	}
	if startup {
		result = errors.Join(result, c.startup.Close())
	}
	return errors.Join(result, c.lock.Close())
}

func observeAPKRemovalPretransactionInputs(ctx context.Context, host string, plan apkRemovalBarrierPlan, snapshot *os.File, inputs []apkRemovalRuntimeBinding) error {
	if _, err := observeAPKRemovalPreCommit(ctx, host, snapshot, plan.SnapshotSHA256, plan.Original, plan.Supervisor, plan.Native, &plan.Lock); err != nil {
		return err
	}
	hooks, err := captureAPKRemovalHooks(ctx, host, &plan.Gate)
	if err != nil || !reflect.DeepEqual(hooks, &plan.Hooks) {
		return errors.Join(errors.New("APK pretransaction original hook inventory changed"), err)
	}
	_, err = observeAPKRemovalMappedRuntime(ctx, plan.Native, inputs)
	return err
}

// The outside observer never owns a native lock OFD. Its retained startup
// observation begins here and cannot replace the keeper's pre-exec custody.
// A future dispatcher can use this owner to retain original evidence before
// its separate release decision, then use the same bridge after keeper loss.
type apkRemovalPretransactionObserver struct {
	bridge          *apkRemovalKeeperBridge
	startup         *apkRemovalStartupCustody
	inputs          []apkRemovalRuntimeBinding
	failed, closed  bool
	recoveryStarted bool
}

func armAPKRemovalPretransactionObserver(ctx context.Context, host string, socket, keeperHandle *os.File, keeper apkNativeProcess, plan apkRemovalBarrierPlan, snapshot *os.File, inputs []apkRemovalRuntimeBinding, original *authenticatedAPKCandidate) (observer *apkRemovalPretransactionObserver, result error) {
	if ctx == nil || original == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host || keeper.ParentPID != os.Getpid() {
		return nil, errors.New("APK pretransaction observer requires authenticated originals and its original keeper")
	}
	if _, err := apkRemovalBarrierPlanDigest(plan); err != nil {
		return nil, err
	}
	o := &apkRemovalPretransactionObserver{inputs: append([]apkRemovalRuntimeBinding(nil), inputs...)}
	defer func() {
		if result != nil {
			result = errors.Join(result, o.Close())
			observer = nil
		}
	}()
	var err error
	o.startup, err = inspectAPKRemovalStartup(ctx, host, o.inputs)
	if err != nil {
		return nil, err
	}
	if err = attestAPKRemovalPretransactionStartup(host, plan, o.inputs, o.startup); err != nil {
		return nil, err
	}
	handoff, err := receiveAPKRemovalKeeperHandoff(ctx, socket, keeperHandle, keeper, plan)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, handoff.Close()) }()
	if err = observeAPKRemovalPretransactionInputs(ctx, host, plan, snapshot, o.inputs); err != nil {
		return nil, err
	}
	handles := append([]*os.File{keeperHandle}, handoff.Handles...)
	o.bridge, err = armStoredAPKRemovalKeeperBridgeWithRelease(ctx, host, plan, snapshot, keeper, handoff.Helper, handles, original)
	if err != nil {
		return nil, err
	}
	if err = o.Revalidate(ctx); err != nil {
		return nil, err
	}
	return o, nil
}

func (o *apkRemovalPretransactionObserver) Revalidate(ctx context.Context) (result error) {
	if o == nil || o.closed || o.failed || o.recoveryStarted || ctx == nil || o.bridge == nil || o.bridge.closed || o.bridge.recovery == nil || o.bridge.journal == nil || o.bridge.store == nil {
		return errors.New("APK pretransaction observer custody is unavailable or refused")
	}
	o.failed = true
	defer func() {
		if result == nil {
			o.failed = false
		}
	}()
	b := o.bridge
	if b.recovery.closed || len(b.recovery.handles) != 4 || b.journal.record.Schema != apkRemovalKeeperReleaseJournalSchema {
		return errors.New("APK pretransaction observer lost authenticated original role custody")
	}
	if err := attestAPKRemovalPretransactionStartup(b.host, b.recovery.plan, o.inputs, o.startup); err != nil {
		return err
	}
	if err := errors.Join(b.store.Revalidate(ctx), b.journal.Revalidate(ctx), o.startup.Revalidate(ctx)); err != nil {
		return err
	}
	for i, role := range []apkNativeProcess{b.journal.record.Keeper, b.recovery.plan.Supervisor, b.recovery.plan.Native, b.journal.record.Helper} {
		if err := validateAPKRemovalProcessHandle(ctx, b.recovery.handles[i], role); err != nil {
			return err
		}
	}
	if err := observeAPKRemovalPretransactionInputs(ctx, b.host, b.recovery.plan, b.recovery.snapshot, o.inputs); err != nil {
		return err
	}
	if err := b.journal.payload.RevalidateSource(ctx); err != nil {
		return err
	}
	return errors.Join(b.journal.revalidateHostSource(ctx, b.host), o.startup.Revalidate(ctx), ctx.Err())
}

func (o *apkRemovalPretransactionObserver) OriginalSHA256(ctx context.Context) (string, error) {
	if err := o.Revalidate(ctx); err != nil {
		return "", err
	}
	return o.bridge.journal.digest, nil
}

// A failed live observation may still enter independently guarded loss recovery.
// The bridge checks original-role reaping and acquires fresh native exclusion;
// it cannot treat the old readiness or this observer as consumer exclusion.
func (o *apkRemovalPretransactionObserver) BeginHostRestoration(ctx context.Context, keys map[string]ed25519.PublicKey, guard func(context.Context) error) (*apkRemovalKeeperHostRecovery, error) {
	if o == nil || o.closed || o.recoveryStarted || o.bridge == nil || guard == nil {
		return nil, errors.New("APK pretransaction recovery requires unused original bridge and independent consumer custody")
	}
	o.recoveryStarted = true
	return o.bridge.BeginHostRestoration(ctx, keys, guard)
}

func (o *apkRemovalPretransactionObserver) Close() error {
	if o == nil || o.closed {
		return nil
	}
	o.closed = true
	return errors.Join(o.startup.Close(), o.bridge.Close())
}
