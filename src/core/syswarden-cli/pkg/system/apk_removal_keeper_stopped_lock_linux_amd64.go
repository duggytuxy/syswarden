//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

const apkRemovalNativeLockStopReceiptSchema = "syswarden-apk-removal-native-lock-stop-receipt/v2"

// This is credential-bound publication evidence. It is not a resume token,
// a complete pretransaction record, consumer exclusion or a hook ACK.
type apkRemovalNativeLockStopReceipt struct {
	Schema       string                        `json:"schema"`
	Profile      string                        `json:"profile"`
	Challenge    string                        `json:"challenge"`
	BootID       string                        `json:"boot_id"`
	Keeper       apkNativeProcess              `json:"keeper"`
	Supervisor   apkNativeProcess              `json:"supervisor"`
	Native       apkNativeProcess              `json:"native"`
	StopSequence uint64                        `json:"stop_sequence"`
	Observation  apkRemovalHeldLockObservation `json:"observation"`
	Repositories apkRemovalRepositoryBinding   `json:"repositories"`
}

// The original keeper alone owns this partial phase. It receives the original
// native pidfd from its actual launched supervisor, then duplicates the native
// lock description directly. No lock OFD is sent to the outside process.
// The later full keeper must consume this same owner, not reacquire the lock.
// There is deliberately no upgrade or native-resume method in this increment.
type apkRemovalKeeperStoppedLock struct {
	mu                sync.Mutex
	owner             *apkRemovalKeeperStoppedLock
	launch            *apkRemovalKeeperSupervisorLaunch
	offer             apkRemovalNativeLockStopOffer
	supervisorHandle  *os.File
	nativeHandle      *os.File
	lock              *apkRemovalNativeLockCustody
	pendingLockFD     *int
	originalAttempted bool
	original          *apkRemovalStoppedOriginal
	nativeBound       bool
	advanced          bool
	sent              bool
	failed            bool
	closed            bool
	closeErr          error
}

// After the original launch claim is consumed, every partial failure returns
// this owner with its error. The caller must retain it, abort/reap the actual
// family and supervisor, then call CloseAfterReaping with a fresh context.
// Startup and the original role channel remain owned by launch throughout.
func holdAPKRemovalKeeperStoppedLock(ctx context.Context, launch *apkRemovalKeeperSupervisorLaunch) (kept *apkRemovalKeeperStoppedLock, result error) {
	if ctx == nil || launch == nil || os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK stopped-lock retention requires the original root keeper launch")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK stopped-lock retention requires a finite deadline")
	}
	c := &apkRemovalKeeperStoppedLock{launch: launch}
	c.owner = c
	if err := launch.claimNativeLock(ctx, c); err != nil {
		if c.hasOriginalClaim() {
			c.failed = true
			return c, err
		}
		return nil, err
	}
	kept = c
	defer func() {
		if result != nil {
			c.failed = true
			kept = c
		}
	}()
	var err error
	c.supervisorHandle, err = duplicateAPKRemovalProcessHandle(ctx, launch.supervisorHandle, launch.supervisor)
	if err != nil {
		return c, err
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, launch.socket, launch.supervisor, c.supervisorHandle, 1)
	if err != nil {
		return c, err
	}
	// Take the delivered reference before parsing. Even malformed offers never
	// trigger implicit custody closure while original roles may still be live.
	c.nativeHandle, received.files = received.files[0], nil
	defer func() { result = errors.Join(result, received.Close()) }()
	if err := decodeAPKTransitionJSON(received.raw, &c.offer); err != nil {
		return c, err
	}
	canonical, err := apkExecutionJSON(c.offer)
	if err != nil || !bytes.Equal(canonical, received.raw) {
		return c, errors.Join(errors.New("APK stopped-lock offer is not canonical"), err)
	}
	if err := c.checkOffer(ctx); err != nil {
		return c, err
	}
	if err := c.checkStoppedNative(ctx); err != nil {
		return c, err
	}
	c.nativeBound = true
	// Do not use the old live-process constructor: it deliberately rejects a
	// ptrace stop. Only this original keeper's authenticated partial phase can
	// initialize existing custody while native is held at its syscall exit.
	c.lock = &apkRemovalNativeLockCustody{root: "/"}
	fd, err := unix.FcntlInt(c.nativeHandle.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return c, err
	}
	c.lock.pidfd = os.NewFile(uintptr(fd), "apk-stopped-native-original-owner")
	c.lock.named, err = openAPKDatabaseLock(ctx, "/", &c.offer.Lock, false)
	if err != nil {
		return c, err
	}
	before, err := c.observeStoppedDescriptor(ctx)
	if err != nil {
		return c, err
	}
	fd, err = unix.PidfdGetfd(int(c.nativeHandle.Fd()), c.offer.Descriptor, 0)
	if err != nil {
		return c, err
	}
	// Preserve even a refused raw duplicate until original-role reaping.
	// Inspect flags before wrapping or calling File.Fd, which may normalize
	// a pollable description shared with the original native process.
	c.pendingLockFD = &fd
	flags, flagsErr := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	fdFlags, fdErr := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if flagsErr != nil || fdErr != nil || flags&unix.O_ACCMODE != unix.O_RDWR || flags & ^(unix.O_RDWR|0o100000) != 0 || fdFlags != unix.FD_CLOEXEC {
		return c, errors.Join(errors.New("APK stopped native lock description has unexpected raw access flags"), flagsErr, fdErr)
	}
	c.lock.file = os.NewFile(uintptr(fd), "apk-keeper-original-stopped-lock")
	c.pendingLockFD = nil
	c.lock.proof = before
	if _, err := c.lock.Observe(ctx, false); err != nil {
		return c, err
	}
	after, err := c.observeStoppedDescriptor(ctx)
	if err != nil || after != before {
		return c, errors.Join(errors.New("APK stopped native lock changed while retaining its description"), err)
	}
	if _, err := c.revalidate(ctx); err != nil {
		return c, err
	}
	return c, nil
}

func (c *apkRemovalKeeperStoppedLock) checkOffer(ctx context.Context) error {
	if c == nil || !c.hasOriginalClaim() || c.nativeHandle == nil || c.closed || ctx == nil {
		return errors.New("APK stopped-lock offer lacks its original keeper owner")
	}
	if err := c.launch.revalidateNativeLockPeer(ctx); err != nil {
		return apkRemovalPreparationCheckFailure("stopped-launch-peer", err)
	}
	o := c.offer
	if o.Schema != apkRemovalNativeLockStopOfferSchema || o.Profile != apkRemovalNativeLockStopProfile || !validSHA256(o.Challenge) || o.StopSequence == 0 || o.Supervisor != c.launch.supervisor || o.Native.PID <= 1 || o.Native.PID == o.Supervisor.PID || o.Native.ParentPID != o.Supervisor.PID || o.Native.Start == 0 || o.Native.Executable != c.launch.nativeIdentity || !o.Repositories.valid() || o.Descriptor == o.Repositories.Descriptor || o.Descriptor < 3 || o.Descriptor > 255 || o.MountID == 0 || o.Tracer <= 1 || o.Lock.Schema != apkDatabaseLockSchema {
		return errors.New("APK stopped-lock offer differs from its original launch and bounded descriptor role")
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != o.BootID {
		return errors.Join(errors.New("APK stopped-lock offer is not from this original boot"), err)
	}
	return ctx.Err()
}

func (c *apkRemovalKeeperStoppedLock) revalidate(ctx context.Context) (apkRemovalHeldLockObservation, error) {
	var empty apkRemovalHeldLockObservation
	if c == nil || c.owner != c || c.failed || c.closed || c.lock == nil || !c.nativeBound {
		return empty, errors.New("APK stopped-lock partial custody is unavailable or refused")
	}
	if err := c.checkOffer(ctx); err != nil {
		return empty, apkRemovalPreparationCheckFailure("stopped-offer", err)
	}
	if err := c.checkStoppedNative(ctx); err != nil {
		return empty, apkRemovalPreparationCheckFailure("stopped-native-before", err)
	}
	observed, err := c.lock.Observe(ctx, false)
	if err != nil {
		return empty, apkRemovalPreparationCheckFailure("stopped-held-ofd", err)
	}
	native, err := c.observeStoppedDescriptor(ctx)
	if err != nil || native != c.lock.proof || observed.Original != c.lock.proof || observed.Exited {
		return empty, errors.Join(errors.New("APK stopped-lock receipt lost the original native descriptor"), err)
	}
	if err := c.checkStoppedNative(ctx); err != nil {
		return empty, apkRemovalPreparationCheckFailure("stopped-native-after", err)
	}
	if c.original != nil && c.original.ready {
		if err := c.original.revalidate(ctx, c); err != nil {
			return empty, apkRemovalPreparationCheckFailure("stopped-original-snapshot", err)
		}
	}
	return observed, ctx.Err()
}

func (c *apkRemovalKeeperStoppedLock) Revalidate(ctx context.Context) (result error) {
	if c == nil {
		return errors.New("APK stopped-lock owner is absent")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.advanced {
		return errors.New("APK original flock-stop authority was consumed by first-hook advancement")
	}
	defer func() {
		if result != nil {
			c.failed = true
		}
	}()
	_, result = c.revalidate(ctx)
	return result
}

// Send exactly one credential-bearing receipt over the original role channel.
// No descriptor is attached and no packet field releases the stopped native.
func (c *apkRemovalKeeperStoppedLock) SendReceipt(ctx context.Context) (result error) {
	if c == nil {
		return errors.New("APK stopped-lock receipt owner is absent")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer func() {
		if result != nil {
			c.failed = true
		}
	}()
	if c.owner != c || c.sent || c.failed || c.closed {
		return errors.New("APK stopped-lock receipt is one-shot and original-owner only")
	}
	c.sent = true
	observed, err := c.revalidate(ctx)
	if err != nil {
		return err
	}
	r := apkRemovalNativeLockStopReceipt{
		Schema: apkRemovalNativeLockStopReceiptSchema, Profile: c.offer.Profile,
		Challenge: c.offer.Challenge, BootID: c.offer.BootID,
		Keeper: c.launch.keeper, Supervisor: c.offer.Supervisor, Native: c.offer.Native,
		StopSequence: c.offer.StopSequence, Observation: observed, Repositories: c.offer.Repositories,
	}
	raw, err := apkExecutionJSON(r)
	if err != nil {
		return err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, c.launch.socket, raw, nil); err != nil {
		return err
	}
	_, err = c.revalidate(ctx)
	return err
}

// Closure drops references only. It never unlocks a native OFD explicitly and
// does not claim successful removal, complete recovery or future phase upgrade.
func (c *apkRemovalKeeperStoppedLock) CloseAfterReaping(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasOriginalClaim() {
		return errors.New("APK stopped-lock copy cannot close original keeper custody")
	}
	if c.closed {
		return c.closeErr
	}
	if ctx == nil || ctx.Err() != nil {
		return errors.New("APK stopped-lock closure requires a fresh live cleanup context")
	}
	// A failed early duplicate may leave only launch's original retained handle.
	// The genuine launch remains alive and owned throughout this partial phase.
	supervisor := c.supervisorHandle
	if supervisor == nil {
		supervisor = c.launch.supervisorHandle
	}
	reaped, err := apkRemovalOriginalProcessReaped(ctx, supervisor)
	if err != nil || !reaped {
		return errors.Join(errors.New("APK stopped-lock closure precedes original supervisor reaping"), err)
	}
	if c.nativeBound || c.pendingLockFD != nil || c.lock != nil && c.lock.file != nil {
		reaped, err := apkRemovalOriginalProcessReaped(ctx, c.nativeHandle)
		if err != nil || !reaped {
			return errors.Join(errors.New("APK stopped-lock closure precedes original native reaping"), err)
		}
	}
	var result error
	if c.lock != nil && c.lock.file != nil && c.lock.pidfd != nil && c.lock.named != nil {
		_, result = c.lock.Observe(ctx, true)
	}
	c.closed = true
	result = errors.Join(result, c.original.closeAfterReaping(c))
	if c.pendingLockFD != nil {
		result = errors.Join(result, unix.Close(*c.pendingLockFD))
		c.pendingLockFD = nil
	}
	if c.lock != nil {
		result = errors.Join(result, c.lock.Close())
	}
	for _, file := range []*os.File{c.nativeHandle, c.supervisorHandle} {
		if file != nil {
			result = errors.Join(result, file.Close())
		}
	}
	// A later supervisor observation can be interrupted after these handles
	// are already closed. Return the terminal outcome on every retry.
	c.closeErr = result
	return result
}

func (c *apkRemovalKeeperStoppedLock) observeStoppedDescriptor(ctx context.Context) (apkRemovalDescriptorLockObservation, error) {
	var empty apkRemovalDescriptorLockObservation
	if c == nil || c.owner != c || c.lock == nil || c.lock.named == nil {
		return empty, errors.New("APK stopped native descriptor lacks independent named custody")
	}
	if err := c.checkStoppedNative(ctx); err != nil {
		return empty, err
	}
	if err := c.lock.named.Revalidate(ctx); err != nil {
		return empty, err
	}
	mount, err := openRCWireGuardMutexMount(c.lock.named.file)
	if err != nil || mount != c.offer.MountID {
		return empty, errors.Join(errors.New("APK stopped native lock mount differs from the original offer"), err)
	}
	raw, err := readAPKRemovalKeeperStopProc(c.offer.Native.PID, "fdinfo/"+strconv.Itoa(c.offer.Descriptor), 4096)
	if err != nil {
		return empty, err
	}
	device, err := parseAPKRemovalDescriptorFlock(raw, c.offer.Native.PID, c.offer.Lock.Lock.Inode, mount)
	if err != nil {
		return empty, err
	}
	if err := c.checkStoppedNative(ctx); err != nil {
		return empty, err
	}
	return apkRemovalDescriptorLockObservation{Native: c.offer.Native, Descriptor: strconv.Itoa(c.offer.Descriptor), Lock: c.offer.Lock.Lock, MountID: mount, KernelDevice: device, InfoSHA256: apkTransitionDigest(raw)}, nil
}

// The launch records the exact attempted owner before any validation or I/O.
// This ownership check remains available on a failed attempt for safe closure.
func (c *apkRemovalKeeperStoppedLock) hasOriginalClaim() bool {
	if c == nil || c.owner != c || c.launch == nil || c.launch.state == nil {
		return false
	}
	c.launch.state.mu.Lock()
	defer c.launch.state.mu.Unlock()
	return c.launch.state.owner == c.launch && c.launch.state.nativeLockAttempted && c.launch.state.nativeLockOwner == c
}
