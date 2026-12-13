//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"sync"
)

// A session is created inside the original supervisor only after its own
// controller has joined the blocked native/helper pair. It is never decoded
// from a journal. Copies share state and cannot claim the original identity.
type apkRemovalSupervisorSession struct {
	outside, supervisor, keeper, native, helper apkNativeProcess
	plan                                        apkRemovalBarrierPlan
	family                                      *apkRemovalFamilyController
	socket                                      *os.File
	outsideHandle, keeperHandle                 *os.File
	nativeHandle, helperHandle                  *os.File
	startup                                     *apkRemovalStartupCustody
	inputs                                      []apkRemovalRuntimeBinding
	snapshot                                    *os.File
	state                                       *apkRemovalSupervisorSessionState
}

type apkRemovalSupervisorSessionState struct {
	mu     sync.Mutex
	owner  *apkRemovalSupervisorSession
	failed bool
	closed bool
}

func (s *apkRemovalSupervisorSession) checkWitnessOwner(ctx context.Context) error {
	if s == nil || s.state == nil || ctx == nil || s.state.owner != s || s.state.failed || s.state.closed || s.family == nil || s.socket == nil || s.startup == nil || s.snapshot == nil {
		return errors.New("APK supervisor witness lost original live custody")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.supervisor.PID != os.Getpid() || s.supervisor.ParentPID != s.keeper.PID || s.keeper.ParentPID != s.outside.PID || s.native.ParentPID != s.supervisor.PID || s.helper.ParentPID != s.native.PID || s.family.PID != s.native.PID || s.plan.Supervisor != s.supervisor || s.plan.Native != s.native || s.plan.Helper != s.helper.Executable {
		return errors.New("APK supervisor witness process topology differs")
	}
	if _, err := apkRemovalBarrierPlanDigest(s.plan); err != nil {
		return err
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != s.plan.Original.BootID {
		return errors.Join(errors.New("APK supervisor witness original boot changed"), err)
	}
	current, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || current != s.supervisor {
		return errors.Join(errors.New("APK supervisor witness original process changed"), err)
	}
	for _, role := range []struct {
		process apkNativeProcess
		handle  *os.File
	}{{s.outside, s.outsideHandle}, {s.keeper, s.keeperHandle}} {
		if err := validateAPKRemovalProcessHandle(ctx, role.handle, role.process); err != nil {
			return err
		}
	}
	if _, err := attestAPKRemovalKeeperSocket(s.socket, true); err != nil {
		return err
	}
	if err := attestAPKRemovalPretransactionStartup("/", s.plan, s.inputs, s.startup); err != nil {
		return err
	}
	return s.startup.Revalidate(ctx)
}

func (s *apkRemovalSupervisorSession) revalidateWitnessPeer(ctx context.Context) (result error) {
	if s == nil || s.state == nil {
		return errors.New("APK supervisor witness session is absent")
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	defer func() {
		if result != nil {
			s.state.failed = true
		}
	}()
	if err := s.checkWitnessOwner(ctx); err != nil {
		return err
	}
	for _, role := range []struct {
		process apkNativeProcess
		handle  *os.File
	}{{s.native, s.nativeHandle}, {s.helper, s.helperHandle}} {
		if err := validateAPKRemovalProcessHandle(ctx, role.handle, role.process); err != nil {
			return err
		}
	}
	if err := observeAPKRemovalPretransactionInputs(ctx, "/", s.plan, s.snapshot, s.inputs); err != nil {
		return err
	}
	joined, err := s.family.Join(ctx, s.native, s.helper)
	if err != nil {
		return err
	}
	if err := joined.Close(); err != nil {
		return err
	}
	// Join does not replace the still-running controller. Detect closure after
	// that snapshot and repeat exact original-role checks at the final boundary.
	select {
	case <-s.family.done:
		return errors.New("APK supervisor family ended before witness publication")
	default:
	}
	for _, role := range []struct {
		process apkNativeProcess
		handle  *os.File
	}{{s.outside, s.outsideHandle}, {s.keeper, s.keeperHandle}, {s.native, s.nativeHandle}, {s.helper, s.helperHandle}} {
		if err := validateAPKRemovalProcessHandle(ctx, role.handle, role.process); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Terminal receipts account for retained debt only. The original controller's
// completed cleanup and exact original pidfds are required even when the native
// operation failed. No saved family record can replace the live controller.
func (s *apkRemovalSupervisorSession) revalidateWitnessTerminalPeer(ctx context.Context) error {
	if s == nil || s.state == nil {
		return errors.New("APK supervisor terminal witness session is absent")
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	// Operation failure must not prevent bounded closure accounting. Preserve
	// the failure flag; do not turn this successful check into live authority.
	if s.state.owner != s || s.state.closed || ctx == nil || s.family == nil {
		return errors.New("APK supervisor terminal witness lacks original custody")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-s.family.done:
	default:
		return errors.New("APK supervisor terminal witness precedes complete family closure")
	}
	final := s.family.final.Record
	if !final.CleanupComplete || !final.OriginalGroupsReaped || !final.WaitChildrenExhausted || final.Root != s.native.PID {
		return errors.New("APK supervisor terminal witness lacks complete original-family cleanup")
	}
	for _, handle := range []*os.File{s.nativeHandle, s.helperHandle} {
		reaped, err := apkRemovalOriginalProcessReaped(ctx, handle)
		if err != nil || !reaped {
			return errors.Join(errors.New("APK supervisor terminal witness lacks original-role reaping"), err)
		}
	}
	for _, role := range []struct {
		process apkNativeProcess
		handle  *os.File
	}{{s.outside, s.outsideHandle}, {s.keeper, s.keeperHandle}} {
		if err := validateAPKRemovalProcessHandle(ctx, role.handle, role.process); err != nil {
			return err
		}
	}
	current, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || current != s.supervisor || current.ParentPID != s.keeper.PID {
		return errors.Join(errors.New("APK supervisor terminal witness original process changed"), err)
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != s.plan.Original.BootID {
		return errors.Join(errors.New("APK supervisor terminal witness original boot changed"), err)
	}
	if _, err := attestAPKRemovalKeeperSocket(s.socket, true); err != nil {
		return err
	}
	if err := attestAPKRemovalPretransactionStartup("/", s.plan, s.inputs, s.startup); err != nil {
		return err
	}
	return s.startup.Revalidate(ctx)
}
