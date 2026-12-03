//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sync"

	"golang.org/x/sys/unix"
)

type apkRecoveryObserverContextKey struct{}

// This capability exists only while the authenticated recovery hook is blocked
// in its read-only request. Neither a remembered PID nor a command name grants
// admission. Both original process handles and their full identities stay live.
type apkRecoveryReadOnlyObserver struct {
	mu                        sync.Mutex
	closed                    bool
	handoff                   *apkTransitionHandoff
	planSHA256, handoffSHA256 string
	helper, native            apkNativeProcess
	handles                   []*os.File
}

func apkRecoveryObserverFromContext(ctx context.Context) *apkRecoveryReadOnlyObserver {
	if ctx == nil {
		return nil
	}
	proof, _ := ctx.Value(apkRecoveryObserverContextKey{}).(*apkRecoveryReadOnlyObserver)
	return proof
}

func (h *apkTransitionHandoff) revalidateRecoveryObserver(ctx context.Context, native, helper apkNativeProcess) (result error) {
	if ctx == nil || h == nil || h.revalidate == nil || apkRecoveryObserverFromContext(ctx) != nil {
		return errors.New("APK recovery observer requires a fresh authenticated callback")
	}
	proof := &apkRecoveryReadOnlyObserver{handoff: h, planSHA256: h.record.PlanSHA256, handoffSHA256: h.digest, helper: helper, native: native}
	defer func() { result = errors.Join(result, proof.close()) }()
	// The caller authenticated both process identities, exact source bytes, peer
	// credentials, phase and execution authority before entering this function.
	// Reobserve after pidfd_open so reuse during acquisition cannot inherit proof.
	for _, process := range []apkNativeProcess{native, helper} {
		fd, err := unix.PidfdOpen(process.PID, 0)
		if err != nil {
			return err
		}
		proof.handles = append(proof.handles, os.NewFile(uintptr(fd), "apk-recovery-observer"))
	}
	check := context.WithValue(ctx, apkRecoveryObserverContextKey{}, proof)
	if err := proof.check(check); err != nil {
		return err
	}
	if err := h.revalidate(check); err != nil {
		return err
	}
	return proof.check(check)
}

func (proof *apkRecoveryReadOnlyObserver) check(ctx context.Context) error {
	proof.mu.Lock()
	defer proof.mu.Unlock()
	return proof.checkLocked(ctx)
}

func (proof *apkRecoveryReadOnlyObserver) checkLocked(ctx context.Context) error {
	if ctx == nil || apkRecoveryObserverFromContext(ctx) != proof || proof.closed || proof.handoff == nil || len(proof.handles) != 2 {
		return errors.New("APK recovery observer capability is absent or revoked")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	h := proof.handoff
	if !validSHA256(proof.planSHA256) || !validSHA256(proof.handoffSHA256) || h.record.PlanSHA256 != proof.planSHA256 || h.digest != proof.handoffSHA256 || !h.record.RecoveryPreCommitRequired || h.recoveryPreCommit != nil || h.phases > 1 || proof.native.PID <= 1 || proof.helper.PID <= 1 || proof.native.PID == proof.helper.PID || proof.native.ParentPID != h.record.Coordinator.PID || proof.helper.ParentPID != proof.native.PID {
		return errors.New("APK recovery observer lost its authenticated phase or ancestry")
	}
	for index, expected := range []apkNativeProcess{proof.native, proof.helper} {
		if err := validateAPKRemovalProcessHandle(ctx, proof.handles[index], expected); err != nil {
			return err
		}
	}
	// Even a command change to a nonmutating spelling must revoke the proof,
	// rather than evade the generic scanner's mutator admission branch.
	return proof.checkArguments()
}

func (proof *apkRecoveryReadOnlyObserver) admit(ctx context.Context, pid int, arguments []string) (bool, error) {
	proof.mu.Lock()
	defer proof.mu.Unlock()
	if err := proof.checkLocked(ctx); err != nil {
		return false, err
	}
	if pid != proof.helper.PID {
		return false, nil
	}
	expected := []string{"/opt/syswarden/bin/syswarden-cli", "prepare-package-removal", "--retain-apk-payload"}
	if !reflect.DeepEqual(arguments, expected) {
		return false, errors.New("APK recovery observer arguments changed")
	}
	return true, nil
}

func (proof *apkRecoveryReadOnlyObserver) checkArguments() error {
	expected := []string{"/opt/syswarden/bin/syswarden-cli", "prepare-package-removal", "--retain-apk-payload"}
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return err
	}
	raw, readErr := readBoundedFirewallRemovalProcFile(proc, fmt.Sprintf("%d/cmdline", proof.helper.PID), maximumFirewallRemovalCmdlineSize)
	closeErr := proc.Close()
	actual, parseErr := parseFirewallRemovalProcessArguments(raw)
	if readErr != nil || closeErr != nil || parseErr != nil || !reflect.DeepEqual(actual, expected) {
		return errors.Join(errors.New("APK recovery observer actual arguments changed"), readErr, closeErr, parseErr)
	}
	return nil
}

func (proof *apkRecoveryReadOnlyObserver) close() error {
	proof.mu.Lock()
	defer proof.mu.Unlock()
	if proof.closed {
		return nil
	}
	proof.closed = true
	var result error
	for _, handle := range proof.handles {
		result = errors.Join(result, handle.Close())
	}
	proof.handles = nil
	return result
}

func scanInactiveAPKRecoveryProcesses(ctx context.Context, scanner firewallRemovalProcessScanner) error {
	proof := apkRecoveryObserverFromContext(ctx)
	if proof != scanner.readOnlyAPKRecovery {
		return errors.New("inactive process scanner recovery capability changed")
	}
	if proof != nil {
		if err := proof.check(ctx); err != nil {
			return err
		}
	}
	if err := scanner.scan(); err != nil {
		return err
	}
	if proof != nil {
		return proof.check(ctx)
	}
	return ctx.Err()
}
