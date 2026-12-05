//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
)

func verifyAPKNativeHandoffAuthority(directory *pinnedServiceDirectory, digest, approvalSHA string, started bool) error {
	if directory == nil || !validSHA256(digest) || !validSHA256(approvalSHA) {
		return errors.New("APK native authority is unavailable")
	}
	raw, err := readAPKTransitionBytes(directory, "execution-plan.json", 1<<20)
	if err != nil {
		return err
	}
	var plan apkExecutionPlan
	if err := decodeAPKTransitionJSON(raw, &plan); err != nil {
		return err
	}
	if apkTransitionDigest(raw) != digest || plan.Schema != apkExecutionSchema || plan.ProductAccepted {
		return errors.New("APK execution plan binding changed")
	}
	raw, err = readAPKTransitionBytes(directory, "execution-approval.json", 4096)
	if err != nil {
		return err
	}
	var approval apkExecutionApproval
	if err := decodeAPKTransitionJSON(raw, &approval); err != nil {
		return err
	}
	if apkTransitionDigest(raw) != approvalSHA || approval.Schema != apkExecutionSchema || approval.Purpose != "explicit-native-execution" || approval.ExecutionPlanSHA256 != digest || approval.EffectPlanSHA256 != plan.EffectPlanSHA256 {
		return errors.New("APK exact execution approval changed")
	}
	for _, name := range []string{"unresolved.json", "pre-dispatch-refused.json", "completed.json"} {
		if _, err := directory.root.Lstat(name); err == nil || !errors.Is(err, os.ErrNotExist) {
			return errors.New("APK native hook refuses terminal or unresolved execution debt")
		}
	}
	if started {
		raw, err = readAPKTransitionBytes(directory, "native-started.json", 4096)
		if err != nil {
			return err
		}
		var event apkExecutionEvent
		if err := decodeAPKTransitionJSON(raw, &event); err != nil {
			return err
		}
		if event.Schema != apkExecutionSchema || event.State != "native-started" || event.PlanSHA256 != digest || event.ApprovalSHA256 != approvalSHA || event.ProductAccepted || plan.SourceExecutableFence != "" && (plan.SourceExecutableFence != nativeHistoricalExecutionFence || !validSHA256(event.SourceFenceSHA256)) || plan.SourceExecutableFence == "" && event.SourceFenceSHA256 != "" {
			return errors.New("APK native start intent differs from approval")
		}
		if plan.SourceExecutableFence != "" {
			fenced, err := readAPKTransitionBytes(directory, "source-fenced.json", 16384)
			if err != nil || apkTransitionDigest(fenced) != event.SourceFenceSHA256 {
				return errors.New("APK native start lacks its exact source fence witness")
			}
		}
	}
	return nil
}

func validAPKHookPhase(phase string) bool {
	switch phase {
	case "pre-commit", "pre-upgrade", "post-upgrade", "post-commit":
		return true
	}
	return false
}

// RunAPKTransitionHook is restricted transport ingress. A matching receipt or
// root caller alone cannot release a transaction: the live coordinator checks
// kernel message credentials, exact executing bytes and native parent identity.
// This operation never invokes install, reload, discovery or a package manager.
func RunAPKTransitionHook(ctx context.Context, executionPlanSHA256, phase string) error {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		return errors.New("APK native hook requires root custody")
	}
	return runAPKTransitionHookAt(ctx, "/", executionPlanSHA256, phase)
}

func runAPKTransitionHookAt(ctx context.Context, host, digest, phase string) error {
	if !validAPKHookPhase(phase) {
		return errors.New("APK transition hook phase is not compiled")
	}
	return runAPKTransitionHookClientAt(ctx, host, digest, phase)
}

func runAPKTransitionHookClientAt(ctx context.Context, host, digest, phase string) (result error) {
	if ctx == nil || !validSHA256(digest) || (!validAPKHookPhase(phase) && phase != apkRecoveryPreCommitPhase) {
		return errors.New("APK native hook requires an exact execution digest and compiled phase")
	}
	bounded, cancel := context.WithTimeout(ctx, apkNativeHookTimeout)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return err
	}
	parent, err := openAPKTransitionRoot(filepath.Join(host, apkTransitionRoot), false)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(parent)) }()
	path := filepath.Join(host, apkTransitionRoot, "execution-"+digest)
	directory, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(directory)) }()
	info, err := directory.file.Stat()
	if err != nil || info.Mode() != os.ModeDir|0700 {
		return errors.New("APK native hook custody is not private")
	}
	raw, err := readAPKTransitionBytes(directory, "native-handoff.json", 16384)
	if err != nil {
		return err
	}
	var record apkNativeHandoffRecord
	if err := decodeAPKTransitionJSON(raw, &record); err != nil {
		return err
	}
	if !validAPKNativeHandoffRecord(record) || record.PlanSHA256 != digest || !validSHA256(record.ApprovalSHA256) || !validSHA256(record.Helper.SHA256) {
		return errors.New("APK retained handoff record is malformed")
	}
	if err := verifyAPKNativeHandoffAuthority(directory, digest, record.ApprovalSHA256, true); err != nil {
		return err
	}
	current, err := observeAPKNativeProcess(bounded, os.Getpid())
	if err != nil {
		return err
	}
	var recoveryNative apkNativeProcess
	var recoveryOriginal []byte
	if phase == apkRecoveryPreCommitPhase {
		_, source, original, err := loadAPKRecoveryPreCommitAuthority(directory, record)
		if err != nil {
			return err
		}
		if current.Executable != source {
			return errors.New("APK recovery hook is not the approved source CLI")
		}
		childRaw, err := readAPKTransitionBytes(directory, "native-child.json", 16384)
		if err != nil {
			return err
		}
		if decodeAPKTransitionJSON(childRaw, &recoveryNative) != nil || recoveryNative.PID <= 1 || current.ParentPID != recoveryNative.PID {
			return errors.New("APK recovery hook has no exact native parent")
		}
		live, err := observeAPKNativeProcess(bounded, recoveryNative.PID)
		if err != nil || live != recoveryNative {
			return errors.New("APK recovery native parent changed")
		}
		active, err := readAPKNativeHookMode(parent.root, "active-hook", 0700)
		if err != nil || !reflect.DeepEqual(active, record.Active) {
			return errors.New("APK recovery active dispatcher differs from handoff")
		}
		recoveryOriginal = original
	} else if phase != "post-upgrade" && current.Executable != record.Helper {
		return errors.New("APK hook is not the exact retained candidate helper")
	}
	if phase == "post-upgrade" && current.Executable.SHA256 != record.Helper.SHA256 {
		return errors.New("APK post-upgrade hook is not the authenticated candidate")
	}
	server, err := observeAPKNativeProcess(bounded, record.Coordinator.PID)
	if err != nil || !sameAPKCoordinatorProcess(server, record.Coordinator, phase) {
		return errors.New("APK hook coordinator is no longer the original live process")
	}
	socket := fmt.Sprintf("/proc/self/fd/%d/%s", directory.fd, apkNativeSocketName)
	dialer := net.Dialer{Timeout: apkNativeHookTimeout}
	connected, err := dialer.DialContext(bounded, "unixpacket", socket)
	if err != nil {
		return fmt.Errorf("APK commit remains refused without its original coordinator: %w", err)
	}
	conn, ok := connected.(*net.UnixConn)
	if !ok {
		_ = connected.Close()
		return errors.New("APK transport is not a local credential socket")
	}
	defer func() { result = errors.Join(result, conn.Close()) }()
	stop := context.AfterFunc(bounded, func() { _ = conn.Close() })
	defer stop()
	if err := configureAPKHookConnection(conn); err != nil {
		return err
	}
	request := apkNativeHookPacket{apkNativeHandoffSchema, digest, apkTransitionDigest(raw), phase, "request"}
	if err := writeAPKHookPacket(conn, request); err != nil {
		return err
	}
	response, credentials, err := readAPKHookPacket(conn)
	if err != nil {
		return err
	}
	request.Status = "continue"
	if response != request || int(credentials.Pid) != record.Coordinator.PID || int64(credentials.Uid) != int64(os.Geteuid()) || int64(credentials.Gid) != int64(os.Getegid()) {
		return errors.New("APK hook response is not from the exact coordinator")
	}
	server, err = observeAPKNativeProcess(bounded, record.Coordinator.PID)
	if err != nil || !sameAPKCoordinatorProcess(server, record.Coordinator, phase) {
		return errors.New("APK coordinator changed during authorization")
	}
	if phase == apkRecoveryPreCommitPhase {
		if err := verifyAPKNativeHandoffAuthority(directory, digest, record.ApprovalSHA256, true); err != nil {
			return err
		}
		_, source, original, err := loadAPKRecoveryPreCommitAuthority(directory, record)
		if err != nil || source != current.Executable || !bytes.Equal(original, recoveryOriginal) {
			return errors.New("APK recovery authority changed before completion")
		}
		again, err := observeAPKNativeProcess(bounded, current.PID)
		if err != nil || again != current {
			return errors.New("APK recovery source changed before completion")
		}
		live, err := observeAPKNativeProcess(bounded, recoveryNative.PID)
		if err != nil || live != recoveryNative {
			return errors.New("APK recovery native parent changed before completion")
		}
		active, err := readAPKNativeHookMode(parent.root, "active-hook", 0700)
		if err != nil || !reflect.DeepEqual(active, record.Active) {
			return errors.New("APK recovery dispatcher changed before completion")
		}
		named, err := os.Lstat(filepath.Join(host, "opt/syswarden/bin/syswarden-cli")) // #nosec G703 -- Read-only name revalidation must match the retained authenticated source identity before recovery completion.
		if err != nil || !named.Mode().IsRegular() || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != source.Identity {
			return errors.New("APK recovery source name changed before completion")
		}
		if err := attestRetainedDirectoryParent(path, directory, false); err != nil {
			return err
		}
		if err := attestRetainedDirectoryParent(filepath.Join(host, apkTransitionRoot), parent, false); err != nil {
			return err
		}
	}
	return bounded.Err()
}
