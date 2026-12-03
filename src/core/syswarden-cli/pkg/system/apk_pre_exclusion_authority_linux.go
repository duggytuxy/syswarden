//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
)

const apkPreExclusionAction = "retire-exact-apk-gates-before-source-exclusion-or-native-dispatch"

func apkPreExclusionUnattempted(directory *pinnedServiceDirectory) error {
	if err := apkHistoricalUnattempted(directory); err != nil {
		return err
	}
	for _, name := range []string{"source-fence-intent.json", "source-fenced.json", "armed.json", "source-restoration-approval.json", "source-restored.json", "source-retire-dispatcher.json", "source-retire-gate.json", "source-restoration-closed.json"} {
		if _, err := directory.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("APK pre-exclusion recovery refuses source exclusion or another recovery phase"), err)
		}
	}
	return nil
}

func readAPKPreExclusionPublication(directory *pinnedServiceDirectory, digest string, plan apkExecutionPlan, approvalRaw []byte) (apkGatePublicationIntent, []byte, error) {
	var intent apkGatePublicationIntent
	raw, err := readAPKTransitionBytes(directory, "native-gate-publication.json", 32768)
	if err != nil {
		return intent, nil, err
	}
	if decodeAPKTransitionJSON(raw, &intent) != nil || intent.Schema != apkGatePublicationSchema || intent.PlanSHA256 != digest || intent.ApprovalSHA256 != apkTransitionDigest(approvalRaw) || intent.Helper.SHA256 != plan.CandidateCLISHA256 || intent.Coordinator.PID <= 1 || intent.Coordinator.ParentPID <= 0 || intent.Coordinator.Start == 0 || intent.Coordinator.Executable.SHA256 != plan.CandidateCLISHA256 {
		return intent, nil, errors.New("APK gate publication differs from original approved candidate custody")
	}
	body, err := apkTransitionGateBytes(digest)
	if err != nil {
		return intent, nil, err
	}
	for _, gate := range []struct {
		publication apkGatePublication
		name        string
		mode        uint32
	}{{intent.Dispatcher, "active-hook", 0700}, {intent.Hook, apkTransitionGateName, 0755}} {
		publication := gate.publication
		entry := publication.Anonymous
		identity := entry.Identity
		if publication.Name != gate.name || entry.Path != gate.name || entry.Absent || entry.LinkTarget != "" || identity.Links != 0 || identity.Device == 0 || identity.Inode == 0 || int64(identity.UID) != int64(os.Geteuid()) || int64(identity.GID) != int64(os.Getegid()) || identity.Mode != syscall.S_IFREG|gate.mode || identity.Size != int64(len(body)) || !bytes.Equal(entry.Content, body) || publication.Birth.Seconds <= 0 || publication.Birth.Nanoseconds >= 1e9 || publication.Parent.Mode&syscall.S_IFMT != syscall.S_IFDIR || publication.Parent.Mode&0022 != 0 || int64(publication.Parent.UID) != int64(os.Geteuid()) || int64(publication.Parent.GID) != int64(os.Getegid()) || publication.Parent.Inode == 0 {
			return intent, nil, errors.New("APK anonymous gate publication has invalid exact metadata or bytes")
		}
	}
	approvedParent := false
	if plan.NativeHooks != nil {
		for _, entry := range plan.NativeHooks.Entries {
			if entry.Path == apkTransitionGateDirectory && !entry.Absent && apkLauncherSameParent(entry.Identity, intent.Hook.Parent) {
				approvedParent = true
			}
		}
	}
	if !approvedParent {
		return intent, nil, errors.New("APK gate publication parent differs from original hook review")
	}
	if handoffRaw, err := readAPKTransitionBytes(directory, "native-handoff.json", 16384); err == nil {
		var handoff apkNativeHandoffRecord
		if decodeAPKTransitionJSON(handoffRaw, &handoff) != nil || !validAPKNativeHandoffRecord(handoff) || handoff.PlanSHA256 != digest || handoff.ApprovalSHA256 != intent.ApprovalSHA256 || handoff.Helper != intent.Helper || handoff.Coordinator != intent.Coordinator || !matchAPKGatePublication(handoff.Active, intent.Dispatcher.Birth, intent.Dispatcher) || !matchAPKGatePublication(handoff.Hook, intent.Hook.Birth, intent.Hook) {
			return intent, nil, errors.New("APK completed gate handoff differs from its publication intent")
		}
		if err := verifyAPKRecoveryPreCommitObligation(plan, handoff); err != nil {
			return intent, nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return intent, nil, err
	}
	return intent, raw, nil
}

func apkPreExclusionEvidence(directory *pinnedServiceDirectory) (evidence map[string]string, result error) {
	journal, err := captureAPKRecoveryJournal(context.Background(), directory, false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, journal.Revalidate(context.Background()), journal.Close()) }()
	for _, name := range []string{"execution-plan.json", "execution-approval.json", "native-gate-publication.json", "native-gate-intent.json", "original-runtime.json", "candidate-helper"} {
		if !validSHA256(journal.original[name]) {
			return nil, errors.New("APK recovery lacks required original evidence")
		}
	}
	return journal.original, nil
}

func attestAPKPreExclusionHooks(ctx context.Context, host string, hooks, journal *pinnedServiceDirectory, plan apkExecutionPlan, intent apkGatePublicationIntent, publicationSHA string) error {
	if err := inspectAPKPreExclusionGate(hooks, journal, intent.Hook, publicationSHA, 0755); err != nil {
		return err
	}
	var gate *apkTransitionHostEntry
	var quarantine *apkTerminalGateQuarantine
	ignored := ""
	actual, err := readAPKPublishedGate(hooks, intent.Hook, 0755)
	if err == nil {
		gate = &actual
		ignored = actual.Path
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if gate == nil {
		retireName, _, _ := apkPreExclusionGateRecordNames(intent.Hook.Name)
		raw, err := readAPKTransitionBytes(journal, retireName, 16384)
		if err == nil {
			var retirement apkTerminalGateRetirement
			if decodeAPKTransitionJSON(raw, &retirement) != nil {
				return errors.New("APK pre-exclusion quarantine intent changed")
			}
			moved, err := readAPKNativeHook(hooks.root, retirement.Quarantine)
			if err == nil {
				quarantine = &apkTerminalGateQuarantine{host: host, entry: moved}
				ignored = filepath.Join(apkTransitionGateDirectory, moved.Path)
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return attestAPKRecoveryHookInventory(ctx, host, plan, gate, quarantine, ignored)
}

func attestAPKRecoveryHookInventory(ctx context.Context, host string, plan apkExecutionPlan, gate *apkTransitionHostEntry, quarantine *apkTerminalGateQuarantine, ignored string) error {
	observed, err := captureAPKNativeHooksWithTerminalQuarantine(ctx, host, gate, quarantine)
	if err != nil {
		return err
	}
	if plan.NativeHooks == nil {
		return errors.New("APK pre-exclusion hook proposal is missing")
	}
	remaining := make([]apkTransitionHostEntry, 0, len(observed.Entries))
	for _, entry := range observed.Entries {
		if ignored != "" && entry.Path == ignored {
			continue
		}
		remaining = append(remaining, entry)
	}
	if len(remaining) != len(plan.NativeHooks.Entries) {
		return errors.New("APK pre-exclusion recovery found unreviewed native hooks")
	}
	for index, original := range plan.NativeHooks.Entries {
		actual := remaining[index]
		if original.Path == apkTransitionGateDirectory && actual.Path == original.Path && !original.Absent && !actual.Absent {
			if !apkLauncherSameParent(actual.Identity, original.Identity) {
				return errors.New("APK pre-exclusion hook parent authority changed")
			}
			actual.Identity = original.Identity
		}
		if !reflect.DeepEqual(actual, original) {
			return errors.New("APK pre-exclusion native hook inventory changed")
		}
	}
	return ctx.Err()
}

// Older completed handoffs did not carry anonymous-publication intent. When a
// newer producer supplies it, recovery must validate its exact relationship to
// the original handoff rather than accepting an additional opaque hash.
func validateAPKOptionalGatePublication(directory *pinnedServiceDirectory, digest string, plan apkExecutionPlan, approvalRaw []byte) error {
	if _, err := directory.root.Lstat("native-gate-publication.json"); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if plan.SourceExecutableFence != nativeHistoricalExecutionFence {
		return errors.New("APK anonymous publication has no historical source contract")
	}
	if _, err := readAPKTransitionBytes(directory, "native-handoff.json", 16384); err != nil {
		return err
	}
	_, _, err := readAPKPreExclusionPublication(directory, digest, plan, approvalRaw)
	return err
}

func attestAPKHistoricalRecoveryHooks(ctx context.Context, host string, hooks, journal *pinnedServiceDirectory, plan apkExecutionPlan, handoff apkNativeHandoffRecord) error {
	if err := attestRetainedDirectoryParent(filepath.Join(host, apkTransitionGateDirectory), hooks, false); err != nil {
		return err
	}
	if err := verifyAPKSharedHookDirectoryOrigin(hooks, plan.HookDirectoryOrigin); err != nil {
		return err
	}
	if err := inspectAPKHistoricalGate(hooks, journal, apkTransitionGateName, handoff.Hook, 0755, "source-retire-gate.json"); err != nil {
		return err
	}
	var gate *apkTransitionHostEntry
	var quarantine *apkTerminalGateQuarantine
	ignored := ""
	actual, err := readAPKNativeHook(hooks.root, apkTransitionGateName)
	if err == nil {
		gate = &actual
		ignored = actual.Path
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if gate == nil {
		raw, err := readAPKTransitionBytes(journal, "source-retire-gate.json", 16384)
		if err != nil {
			return err
		}
		var retirement apkTerminalGateRetirement
		if decodeAPKTransitionJSON(raw, &retirement) != nil {
			return errors.New("APK historical hook retirement is invalid")
		}
		moved, err := readAPKNativeHook(hooks.root, retirement.Quarantine)
		if err == nil {
			quarantine = &apkTerminalGateQuarantine{host: host, entry: moved}
			ignored = filepath.Join(apkTransitionGateDirectory, moved.Path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return attestAPKRecoveryHookInventory(ctx, host, plan, gate, quarantine, ignored)
}

func requireAPKRecoveryGateAbsence(parent, journal *pinnedServiceDirectory, name, retirementName string) error {
	if err := attestRetainedDirectoryParent(parent.file.Name(), parent, false); err != nil {
		return err
	}
	if _, err := parent.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("APK recovery gate reappeared before closure"), err)
	}
	raw, err := readAPKTransitionBytes(journal, retirementName, 16384)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var retirement apkTerminalGateRetirement
	if decodeAPKTransitionJSON(raw, &retirement) != nil || retirement.Name != name || !safeAssetName(retirement.Quarantine) {
		return errors.New("APK recovery retirement quarantine is invalid")
	}
	if _, err := parent.root.Lstat(retirement.Quarantine); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("APK recovery quarantine remains before closure"), err)
	}
	return nil
}
