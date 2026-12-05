//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
)

// An inactive source without a hook can enroll the original empty directory
// before APK changes the host. This observation confers no directory ownership.
func observeAPKHistoricalManagedParent(ctx context.Context, host string, journal *pinnedServiceDirectory, gate *apkTransitionHostEntry) (_ *apkManagedHookParent, result error) {
	root, err := openAPKLauncherLifecycleAnchor(ctx, host)
	if err != nil {
		return nil, err
	}
	store := &apkLauncherLifecycleStore{ctx: ctx, host: host, anchor: root}
	defer func() { result = errors.Join(result, store.close()) }()
	for _, path := range []string{"usr", "usr/lib"} {
		if err := store.pin(path); err != nil {
			return nil, err
		}
	}
	privateDir := filepath.Dir(apkRecoveryHookSourcePath)
	if _, err := root.Lstat(privateDir); err == nil {
		if err := store.pin(privateDir); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, name := range []string{apkRecoveryHookSourcePath, "lib/apk/commit_hooks.d"} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.Join(errors.New("APK managed hook preparation found an occupied source or alternate directory"), err)
		}
	}
	dir, parent, err := store.openManagedHookParent()
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(dir)) }()
	allowed := ""
	if gate != nil {
		actual, err := readAPKNativeHook(dir.root, apkTransitionGateName)
		if err != nil || !reflect.DeepEqual(actual, *gate) {
			return nil, errors.Join(errors.New("APK managed hook preparation lost its own active transaction gate"), err)
		}
		allowed = apkTransitionGateName
	}
	occupied, err := managedDirectoryHasOtherEntries(dir, allowed)
	if err != nil || occupied {
		return nil, errors.Join(errors.New("APK historical hook publication requires the original empty directory"), err)
	}
	if err := errors.Join(checkAPKManagedMounts(journal, dir), store.check()); err != nil {
		return nil, err
	}
	return &parent, ctx.Err()
}

func verifyAPKPreparationHookAdmission(ctx context.Context, host string, directory *pinnedServiceDirectory, plan apkTransitionPlan, snapshot []apkTransitionHostEntry, gate *apkTransitionHostEntry) error {
	if plan.ManagedHookParent == nil {
		return admitAPKTransitionTriggers(snapshot, plan.PackageName, plan.Inventory)
	}
	hook, err := apkTransitionRecoveryHook(plan.Inventory)
	if err != nil || hook.Path != apkRecoveryHookSourcePath || plan.HistoricalSource == nil || !plan.Policy.inactive() {
		return errors.Join(errors.New("APK hook parent has no historical managed-hook preparation"), err)
	}
	observed, err := observeAPKHistoricalManagedParent(ctx, host, directory, gate)
	if err != nil || *observed != *plan.ManagedHookParent {
		return errors.Join(errors.New("APK historical hook directory changed since preparation"), err)
	}
	return admitAPKTransitionTriggersForSource(snapshot, plan.PackageName, plan.Inventory, plan.HistoricalSource)
}

const historicalAPKManagedPublicationName = "historical-managed-hook-publication.json"
const historicalAPKManagedPublicationSchema = "syswarden-historical-apk-managed-hook-publication/v1"

type historicalAPKManagedHookPublication struct {
	Schema                string                  `json:"schema"`
	ExecutionSHA256       string                  `json:"execution_sha256"`
	ResultSHA256          string                  `json:"native_result_sha256"`
	LauncherReceiptSHA256 string                  `json:"launcher_receipt_sha256"`
	Parent                apkManagedHookParent    `json:"parent"`
	Native                apkLauncherNativeRecord `json:"native"`
	Hook                  apkManagedHookReceipt   `json:"hook"`
}

func (authority *apkTerminalAuthority) publishHistoricalManagedHook(ctx context.Context) (result error) {
	original := authority.prepared.plan.ManagedHookParent
	if original == nil {
		return nil
	}
	if authority.database == nil || !authority.database.held || authority.plan.SourceExecutableFence != nativeHistoricalExecutionFence ||
		authority.plan.RuntimeActivationPending || !authority.plan.LauncherLineage.Absent || authority.plan.LauncherTransfer != nil ||
		authority.plan.HookDirectoryOrigin != nil || authority.plan.RecoveryPreCommitRequired || authority.prepared.plan.HistoricalSource == nil {
		return errors.New("APK managed hook publication lacks inactive historical execution authority")
	}
	journalPath, err := filepath.Rel(authority.host, authority.directory.file.Name())
	if err != nil {
		return err
	}
	owner := &apkLauncherLifecycleStore{host: authority.host, ctx: ctx, journal: authority.directory, journalPath: journalPath}
	root, err := openAPKLauncherLifecycleAnchor(ctx, authority.host)
	if err != nil {
		return err
	}
	owner.anchor = root
	defer func() { owner.journal = nil; result = errors.Join(result, owner.close()) }()
	dir, observed, err := owner.openManagedHookParent()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(dir)) }()
	if observed != *original || observed.Absent {
		return errors.New("APK shared hook directory differs from the original generation")
	}
	originalNative, err := authority.committedManagedHookRegistration(ctx, root)
	if err != nil {
		return err
	}
	resultRaw := authority.records["native-result.json"]
	if len(resultRaw) == 0 || !validSHA256(authority.receipt) {
		return errors.New("APK managed hook lacks native success or launcher custody")
	}
	guard := func() error {
		if err := authority.Revalidate(ctx); err != nil {
			return err
		}
		again, err := inspectManagedDirectory(dir)
		if err != nil || again != *original || checkAPKManagedMounts(authority.directory, dir) != nil {
			return errors.Join(errors.New("APK managed hook publication parent or mount changed"), err)
		}
		actual, err := authority.committedManagedHookRegistration(ctx, root)
		if err != nil || actual != originalNative {
			return errors.Join(errors.New("APK signed managed hook or registration changed"), err)
		}
		return owner.check()
	}
	digest := apkTransitionDigest(resultRaw)
	hook, err := owner.linkManagedRecoveryHook(dir, *original, "", authority.digest, digest, originalNative, guard)
	if err != nil {
		return err
	}
	receipt := historicalAPKManagedHookPublication{historicalAPKManagedPublicationSchema, authority.digest, digest, authority.receipt, *original, originalNative, *hook}
	raw, err := apkExecutionJSON(receipt)
	if err != nil {
		return err
	}
	if err := writeAPKTerminalExact(authority.directory, historicalAPKManagedPublicationName, raw); err != nil {
		return err
	}
	return guard()
}

func (authority *apkTerminalAuthority) committedManagedHookRegistration(ctx context.Context, root *os.Root) (apkLauncherNativeRecord, error) {
	var empty apkLauncherNativeRecord
	files, err := captureAPKLauncherPayload(ctx, root)
	if err != nil || !apkPayloadUsesManagedHook(files) {
		return empty, errors.Join(errors.New("APK installed payload lacks the authenticated managed hook source"), err)
	}
	_, raw, err := apkLauncherReadFile(ctx, root, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, syscall.S_IFREG|0644, true)
	if err != nil {
		return empty, err
	}
	records, err := parseAPKLauncherRegistrations(raw)
	if err != nil {
		return empty, err
	}
	if apkHasSharedDirectoryClaim(records) {
		return empty, errors.New("APK registered ownership overlaps the original hook directory")
	}
	native, err := attestAPKLauncherCommittedRegistration(records, files)
	if err != nil || native.Name != authority.prepared.plan.PackageName || native.Version != authority.prepared.plan.CandidateVersion || native.Checksum != authority.plan.CandidateAPKChecksum {
		return empty, errors.Join(errors.New("APK committed hook source differs from the reviewed package"), err)
	}
	original, err := parseAPKLauncherRegistrations(authority.records["native-post-commit-database.txt"])
	if err != nil || original[native.Name].raw != records[native.Name].raw {
		return empty, errors.Join(errors.New("APK managed hook registration differs from the native post-commit witness"), err)
	}
	return native, nil
}

// verifyHistoricalManagedHookState accepts the post-transaction vacancy, or
// the exact inode armed by this execution. A digest match on a new inode
// cannot establish the pending publication after a process interruption.
func (authority *apkTerminalAuthority) verifyHistoricalManagedHookState(ctx context.Context) (result error) {
	want := authority.prepared.plan.ManagedHookParent
	dir, err := openExistingPinnedServiceDirectory(filepath.Join(authority.host, apkTransitionGateDirectory))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(dir)) }()
	parent, err := inspectManagedDirectory(dir)
	if err != nil || want == nil || *want != parent || parent.Absent {
		return errors.Join(errors.New("APK terminal managed hook parent changed"), err)
	}
	_, publicErr := dir.root.Lstat(apkManagedHookName)
	receiptRaw, receiptErr := readAPKTransitionBytes(authority.directory, historicalAPKManagedPublicationName, 32768)
	if errors.Is(publicErr, os.ErrNotExist) {
		if !errors.Is(receiptErr, os.ErrNotExist) {
			return errors.New("APK previously published managed hook disappeared")
		}
		return nil
	}
	if publicErr != nil {
		return publicErr
	}
	root, err := openAPKLauncherLifecycleAnchor(ctx, authority.host)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	native, err := authority.committedManagedHookRegistration(ctx, root)
	if err != nil {
		return err
	}
	submitted := apkTransitionDigest(authority.records["native-result.json"])
	armedRaw, err := readAPKTransitionBytes(authority.directory, apkManagedArmed, 128)
	if err != nil {
		return err
	}
	armed := strings.TrimSuffix(string(armedRaw), "\n")
	if !validSHA256(armed) || string(armedRaw) != armed+"\n" {
		return errors.New("APK managed hook arm record differs")
	}
	previous := ""
	for index := 1; index <= apkManagedHookMaxAttempts; index++ {
		attempt, digest, err := readAPKManagedHookAttempt(authority.directory, index, previous, authority.digest, submitted, native, parent)
		if err != nil {
			return err
		}
		if digest == armed {
			actual, err := readAPKPublishedGate(dir, attempt.Stage, 0755)
			if err != nil {
				return err
			}
			expect := historicalAPKManagedHookPublication{historicalAPKManagedPublicationSchema, authority.digest, submitted, authority.receipt, parent, native,
				apkManagedHookReceipt{SubmittedSHA256: submitted, Attempts: index, AttemptSHA256: digest, Linked: actual}}
			if errors.Is(receiptErr, os.ErrNotExist) {
				return nil
			}
			raw, err := apkExecutionJSON(expect)
			if err != nil || receiptErr != nil || !bytes.Equal(raw, receiptRaw) {
				return errors.Join(errors.New("APK managed hook receipt differs from the original publication"), err, receiptErr)
			}
			return nil
		}
		previous = digest
	}
	return errors.New("APK managed hook exhausted the original attempt chain")
}

func allowHistoricalManagedPublicationInventory(directory *pinnedServiceDirectory, names []string, allowed map[string]bool) error {
	hasEvidence := slices.ContainsFunc(names, func(name string) bool {
		return name == historicalAPKManagedPublicationName || name == apkManagedStaged || name == apkManagedArmed || strings.HasPrefix(name, "managed-hook-attempt-")
	})
	if !hasEvidence {
		return nil
	}
	planRaw, err := readAPKTransitionBytes(directory, "execution-plan.json", 1<<20)
	var plan apkExecutionPlan
	if err != nil || decodeAPKTransitionJSON(planRaw, &plan) != nil || plan.ManagedHookParent == nil || plan.SourceExecutableFence != nativeHistoricalExecutionFence ||
		plan.RuntimeActivationPending || !plan.LauncherLineage.Absent || plan.LauncherTransfer != nil || plan.HookDirectoryOrigin != nil || plan.RecoveryPreCommitRequired {
		return errors.New("APK hook publication evidence has no historical managed execution")
	}
	count := 0
	for i := 1; i <= apkManagedHookMaxAttempts && slices.Contains(names, apkManagedHookAttemptName(i)); i++ {
		allowed[apkManagedHookAttemptName(i)] = true
		count = i
	}
	if count == 0 {
		return errors.New("APK managed hook publication lacks its original attempts")
	}
	allowed[apkManagedArmed] = true
	if slices.Contains(names, historicalAPKManagedPublicationName) {
		raw, err := readAPKTransitionBytes(directory, historicalAPKManagedPublicationName, 32768)
		var receipt historicalAPKManagedHookPublication
		if err != nil || decodeAPKTransitionJSON(raw, &receipt) != nil || receipt.Schema != historicalAPKManagedPublicationSchema || receipt.ExecutionSHA256 != apkTransitionDigest(planRaw) ||
			receipt.Parent != *plan.ManagedHookParent || receipt.Hook.Attempts != count || !slices.Contains(names, apkManagedArmed) {
			return errors.New("APK hooked execution has incomplete publication evidence")
		}
		allowed[historicalAPKManagedPublicationName] = true
	} else if !slices.Contains(names, "terminal-closed.json") {
		allowed[apkManagedStaged] = true
	} else {
		return errors.New("APK closed historical execution lacks its original hook publication")
	}
	return nil
}
