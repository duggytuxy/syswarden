//go:build linux

package system

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
)

// This proposal binds observations from one transaction. The coordinator must
// construct it from independently retained inputs before accepting the hook's
// request. A version label, a saved report or this proposal alone cannot admit
// an APK implementation, release a hook or authorize a native erase.
type apkRemovalBarrierPlan struct {
	Original       apkRemovalSnapshotBinding    `json:"original"`
	SnapshotSHA256 string                       `json:"snapshot_sha256"`
	Supervisor     apkNativeProcess             `json:"supervisor"`
	Native         apkNativeProcess             `json:"native"`
	Helper         nativeActivationRuntimeFile  `json:"helper"`
	Lock           apkDatabaseLockProposal      `json:"lock"`
	Gate           apkTransitionHostEntry       `json:"gate"`
	Hooks          apkNativeHookProposal        `json:"hooks"`
	Warnings       []string                     `json:"warnings"`
	RuntimeSHA256  string                       `json:"runtime_sha256,omitempty"`
	StartupSHA256  string                       `json:"startup_sha256,omitempty"`
	Repositories   *apkRemovalRepositoryBinding `json:"repositories,omitempty"`
}

type apkRemovalBarrierObservation struct {
	PlanSHA256   string                         `json:"plan_sha256"`
	Peer         apkRemovalHookPeerObservation  `json:"peer"`
	State        apkRemovalPreCommitObservation `json:"state"`
	Output       apkRemovalOutputObservation    `json:"output"`
	Summary      apkRemovalSummaryObservation   `json:"summary"`
	HooksSHA256  string                         `json:"hooks_sha256"`
	Repositories *apkRemovalRepositoryBinding   `json:"repositories,omitempty"`
}

func apkRemovalBarrierPlanDigest(plan apkRemovalBarrierPlan) (string, error) {
	if err := validateAPKRemovalSnapshotBinding(plan.Original); err != nil {
		return "", err
	}
	if plan.Repositories != nil && (!plan.Repositories.valid() || plan.Warnings == nil || len(plan.Warnings) != 0) {
		return "", errors.New("APK removal barrier requires its original empty repositories and warning-free plan")
	}
	if plan.RuntimeSHA256 != "" && !validSHA256(plan.RuntimeSHA256) {
		return "", errors.New("APK removal barrier runtime digest is malformed")
	}
	if plan.StartupSHA256 != "" && (!validSHA256(plan.StartupSHA256) || !validSHA256(plan.RuntimeSHA256)) {
		return "", errors.New("APK removal barrier startup digest is malformed or lacks its runtime binding")
	}
	if !validSHA256(plan.SnapshotSHA256) || plan.Supervisor.PID != plan.Original.PID ||
		plan.Supervisor.Start != plan.Original.StartTicks || plan.Supervisor.Executable.SHA256 != plan.Original.CLISHA256 ||
		plan.Helper.SHA256 != plan.Original.CLISHA256 || plan.Helper.Identity.Inode == 0 ||
		plan.Native.PID <= 1 || plan.Native.PID == plan.Supervisor.PID || plan.Native.Start == 0 ||
		plan.Native.ParentPID != plan.Supervisor.PID || !validSHA256(plan.Native.Executable.SHA256) ||
		plan.Lock.Lock.Inode == 0 || plan.Gate.Path != apkTransitionGateDirectory+"/"+apkRemovalGateName ||
		plan.Gate.Absent || plan.Gate.LinkTarget != "" || len(plan.Gate.Content) == 0 || len(plan.Gate.Content) > 64<<10 ||
		len(plan.Hooks.Entries) == 0 || len(plan.Hooks.Entries) > 10 || len(plan.Warnings) > 64 {
		return "", errors.New("APK removal barrier proposal mixes or omits original transaction bindings")
	}
	found := 0
	for _, entry := range plan.Hooks.Entries {
		if entry.Path == plan.Gate.Path {
			if !reflect.DeepEqual(entry, plan.Gate) {
				return "", errors.New("APK removal barrier gate differs from its original inventory")
			}
			found++
		}
	}
	if found != 1 {
		return "", errors.New("APK removal barrier proposal lacks exactly one original gate")
	}
	for _, warning := range plan.Warnings {
		if len(warning) > 4096 {
			return "", errors.New("APK removal barrier diagnostic exceeds its bound")
		}
	}
	raw, err := apkExecutionJSON(plan)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}

// Observe one blocked native transaction as a whole. The connection remains
// owned by the coordinator and receives no acknowledgment, including on error.
// Before releasing any barrier, the coordinator still needs independently
// authenticated native semantics, continuous exclusion, descendant containment
// and durable recovery. Repeated observations here do not supply those leases.
func observeAPKRemovalBarrier(ctx context.Context, host string, conn *net.UnixConn, snapshot, output *os.File, plan apkRemovalBarrierPlan, handoffSHA256 string) (apkRemovalBarrierObservation, error) {
	var empty apkRemovalBarrierObservation
	if ctx == nil || conn == nil || snapshot == nil || output == nil ||
		!filepath.IsAbs(host) || filepath.Clean(host) != host ||
		plan.Supervisor.PID != os.Getpid() || !validSHA256(handoffSHA256) {
		return empty, errors.New("APK removal barrier requires its live coordinator and retained inputs")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if plan.Repositories != nil {
		return empty, errors.New("APK removal repository binding requires the guarded descriptor observer")
	}
	digest, err := apkRemovalBarrierPlanDigest(plan)
	if err != nil {
		return empty, err
	}
	checkHooks := func() (string, error) {
		current, err := captureAPKRemovalHooks(ctx, host, &plan.Gate)
		if err != nil || !reflect.DeepEqual(current, &plan.Hooks) {
			return "", errors.Join(errors.New("APK removal barrier hook inventory changed"), err)
		}
		raw, err := apkExecutionJSON(current)
		if err != nil {
			return "", err
		}
		return apkTransitionDigest(raw), nil
	}
	hooks, err := checkHooks()
	if err != nil {
		return empty, err
	}
	peer, err := observeAPKRemovalHookPeer(ctx, conn, apkRemovalHookPeerBinding{
		PlanSHA256: digest, HandoffSHA256: handoffSHA256,
		Supervisor: plan.Supervisor, Native: plan.Native, Helper: plan.Helper,
	})
	if err != nil {
		return empty, err
	}
	readState := func() (apkRemovalPreCommitObservation, error) {
		return observeAPKRemovalPreCommit(ctx, host, snapshot, plan.SnapshotSHA256, plan.Original, plan.Supervisor, plan.Native, &plan.Lock)
	}
	state, err := readState()
	if err != nil {
		return empty, err
	}
	original, err := readAPKRemovalOriginalSnapshot(snapshot, plan.SnapshotSHA256, plan.Original)
	if err != nil {
		return empty, err
	}
	observedOutput, raw, err := observeAPKRemovalOutput(ctx, output, plan.Native, plan.Original.Selected.PackageName)
	if err != nil {
		return empty, err
	}
	summary, err := observeAPKRemovalSummary(raw, original.World, original.Database, plan.Original.Selected, plan.Warnings, "/"+plan.Gate.Path)
	if err != nil {
		return empty, err
	}
	finalOutput, _, err := observeAPKRemovalOutput(ctx, output, plan.Native, plan.Original.Selected.PackageName)
	if err != nil || finalOutput != observedOutput || summary.OutputSHA256 != observedOutput.SHA256 {
		return empty, errors.Join(errors.New("APK removal barrier live summary changed"), err)
	}
	finalHooks, err := checkHooks()
	if err != nil || finalHooks != hooks {
		return empty, errors.Join(errors.New("APK removal barrier final hook inventory changed"), err)
	}
	finalState, err := readState()
	if err != nil || finalState != state {
		return empty, errors.Join(errors.New("APK removal barrier original state or native lock changed"), err)
	}
	for _, expected := range []apkNativeProcess{plan.Supervisor, plan.Native, peer.Helper} {
		current, err := observeAPKNativeProcess(ctx, expected.PID)
		if err != nil || current != expected {
			return empty, errors.Join(errors.New("APK removal barrier process chain changed before completion"), err)
		}
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	return apkRemovalBarrierObservation{PlanSHA256: digest, Peer: peer, State: state, Output: observedOutput, Summary: summary, HooksSHA256: hooks}, nil
}
