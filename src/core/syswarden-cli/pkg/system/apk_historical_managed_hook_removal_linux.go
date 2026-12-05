//go:build linux

package system

import (
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"syscall"
)

// The original directory is always shared. Only its separately witnessed
// executable moves into private quarantine through this execution lineage.
func (h *apkLauncherLifecycleRemoval) historicalManagedHookRemoval(withdraw, terminal bool) (result error) {
	if h == nil || h.execution == nil || h.reference.Kind != "execution" {
		return errors.New("APK managed hook removal lacks an execution lineage")
	}
	ref := h.reference
	path := filepath.Join(h.store.host, apkTransitionRoot, "execution-"+ref.PlanSHA256)
	journal, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(journal)) }()
	raw, err := readAPKTransitionBytes(journal, "execution-plan.json", 1<<20)
	var plan apkExecutionPlan
	if err != nil || apkTransitionDigest(raw) != ref.PlanSHA256 || decodeAPKTransitionJSON(raw, &plan) != nil {
		return errors.New("APK hook withdrawal lost its original execution plan")
	}
	if plan.ManagedHookParent == nil {
		return nil
	}
	ctx := h.store.ctx
	parent := *plan.ManagedHookParent
	if parent.Absent || plan.HookDirectoryOrigin != nil || plan.SourceExecutableFence != nativeHistoricalExecutionFence || plan.RuntimeActivationPending || !plan.LauncherLineage.Absent || plan.LauncherTransfer != nil || plan.RecoveryPreCommitRequired {
		return errors.New("APK managed hook withdrawal has no originally vacant historical publication")
	}
	raw, err = readAPKTransitionBytes(journal, historicalAPKManagedPublicationName, 32768)
	var receipt historicalAPKManagedHookPublication
	if err != nil || decodeAPKTransitionJSON(raw, &receipt) != nil || receipt.Schema != historicalAPKManagedPublicationSchema || receipt.ExecutionSHA256 != ref.PlanSHA256 ||
		receipt.Parent != parent || receipt.LauncherReceiptSHA256 != ref.ReceiptSHA256 || receipt.Native.Name != "syswarden" || receipt.Native.Checksum != plan.CandidateAPKChecksum ||
		!validSHA256(receipt.Native.RecordSHA256) || receipt.Hook.SubmittedSHA256 != receipt.ResultSHA256 || receipt.Hook.CreationSHA256 != "" || receipt.Hook.ParentAtPublication != nil {
		return errors.New("APK managed hook withdrawal differs from its original publication")
	}
	bound := bytes.Clone(raw)
	closedRaw, err := readAPKTransitionBytes(journal, "terminal-closed.json", 4096)
	var closure apkTerminalClosureRecord
	if err != nil || decodeAPKTransitionJSON(closedRaw, &closure) != nil || closure.ManagedHookSHA256 != apkTransitionDigest(bound) {
		return errors.New("APK managed hook publication lacks independent terminal closure")
	}
	nativeResult, err := readAPKTransitionBytes(journal, "native-result.json", 65536)
	var native apkNativeResultRecord
	if err != nil || apkTransitionDigest(nativeResult) != receipt.ResultSHA256 || decodeAPKTransitionJSON(nativeResult, &native) != nil || !native.NativeExited || native.PlanSHA256 != ref.PlanSHA256 {
		return errors.New("APK hook withdrawal lost its witnessed native completion")
	}
	dbRaw, err := readAPKTransitionBytes(journal, "native-post-commit-database.txt", maximumAPKInstalledDatabaseSize)
	if err != nil {
		return err
	}
	original, err := parseAPKLauncherRegistrations(dbRaw)
	if err != nil || original[receipt.Native.Name].checksum != receipt.Native.Checksum || apkTransitionDigest([]byte(original[receipt.Native.Name].raw)) != receipt.Native.RecordSHA256 {
		return errors.Join(errors.New("APK hook withdrawal lost its original registered package"), err)
	}
	dir, _, err := h.store.openManagedHookParent()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(dir)) }()
	proof := func() (apkGatePublication, error) {
		return readManagedHookPublication(journal, parent, ref.PlanSHA256, receipt.Native, &receipt.Hook)
	}
	withdrawal := func() ([]byte, error) {
		if len(h.execution.retirement) == 0 {
			return nil, errors.New("APK managed hook lacks its original removal barrier")
		}
		return apkLauncherCanonical(apkManagedHookWithdrawal{apkManagedHookSchema, closure.ManagedHookSHA256, apkTransitionDigest(h.execution.retirement)})
	}
	// Only terminal inspection can follow the original barrier into the exact
	// approved archive. A new withdrawal must still hold the live exclusion.
	readBarrier := h.execution.removalBarrier
	if terminal && !withdraw {
		readBarrier = h.finalizationBarrier
	}
	check := func(done bool) error {
		if err := errors.Join(ctx.Err(), h.revalidateEvidence(), attestRetainedDirectoryParent(path, journal, false), checkAPKManagedMounts(journal, dir)); err != nil {
			return err
		}
		now, err := inspectManagedDirectory(dir)
		if err != nil || now != parent {
			return errors.Join(errors.New("original APK hook parent changed before withdrawal"), err)
		}
		nowRaw, err := readAPKTransitionBytes(journal, historicalAPKManagedPublicationName, 32768)
		if err != nil || !bytes.Equal(nowRaw, bound) {
			return errors.New("historical APK hook publication changed during withdrawal")
		}
		_, db, err := apkLauncherReadFile(ctx, h.store.anchor, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, syscall.S_IFREG|0644, true)
		if err != nil {
			return err
		}
		records, err := parseAPKLauncherRegistrations(db)
		if err != nil {
			return err
		}
		if err := refuseAPKManagedHookClaim(records); err != nil {
			return err
		}
		for name, reg := range records {
			if validNativeProductPackageName(name) && (name != receipt.Native.Name || reg.checksum != receipt.Native.Checksum || apkTransitionDigest([]byte(reg.raw)) != receipt.Native.RecordSHA256) {
				return errors.New("APK product registration changed since managed hook publication")
			}
		}
		if _, installed := records[receipt.Native.Name]; !installed && len(h.execution.retirement) == 0 {
			return errors.New("APK registration is absent without its original retirement")
		}
		if len(h.execution.retirement) != 0 {
			barrier, err := readBarrier()
			if err != nil {
				return err
			}
			want, err := apkLauncherCanonical(apkLauncherRetirement{apkLauncherCustodySchema, "owned-launcher-retirement", ref.ReceiptSHA256, barrier})
			if err != nil || !bytes.Equal(want, h.execution.retirement) {
				return errors.New("APK managed hook withdrawal no longer matches the original removal barrier")
			}
		}
		pub, err := proof()
		if err != nil {
			return err
		}
		return checkAPKManagedWithdrawalState(dir, journal, pub, receipt.Hook.Linked, withdrawal, done)
	}
	if !withdraw {
		return check(terminal)
	}
	raw, err = withdrawal()
	if err != nil {
		return err
	}
	if err := withdrawAPKManagedHookLeaf(dir, journal, raw, func() error { return check(false) }, proof, h.store.fault); err != nil {
		return err
	}
	return check(true)
}

func allowHistoricalManagedWithdrawalInventory(journal *pinnedServiceDirectory, owner *APKLauncherCustody, names []string, allowed map[string]bool) error {
	if !slices.Contains(names, apkManagedHookRetirement) && !slices.Contains(names, apkManagedQuarantine) && !slices.Contains(names, apkManagedMoved) {
		return nil
	}
	if owner == nil || len(owner.retirement) == 0 {
		return errors.New("APK managed hook withdrawal has no current removal authority")
	}
	pubRaw, err := readAPKTransitionBytes(journal, historicalAPKManagedPublicationName, 32768)
	var pub historicalAPKManagedHookPublication
	if err != nil || decodeAPKTransitionJSON(pubRaw, &pub) != nil || pub.Schema != historicalAPKManagedPublicationSchema || pub.ExecutionSHA256 != owner.record.Binding.PlanSHA256 ||
		pub.LauncherReceiptSHA256 != apkTransitionDigest(owner.receipt) || pub.Parent.Absent {
		return errors.New("APK managed hook withdrawal lacks the current published object")
	}
	want, err := apkLauncherCanonical(apkManagedHookWithdrawal{apkManagedHookSchema, apkTransitionDigest(pubRaw), apkTransitionDigest(owner.retirement)})
	raw, readErr := readAPKTransitionBytes(journal, apkManagedHookRetirement, 4096)
	if err != nil || readErr != nil || !bytes.Equal(raw, want) {
		return errors.New("APK managed hook withdrawal intent differs from the original barrier")
	}
	allowed[apkManagedHookRetirement] = true
	if slices.Contains(names, apkManagedMoved) {
		raw, err := readAPKTransitionBytes(journal, apkManagedMoved, 128)
		if err != nil || string(raw) != apkTransitionDigest(want)+"\n" {
			return errors.New("APK managed hook quarantine receipt differs")
		}
		allowed[apkManagedMoved] = true
	}
	if slices.Contains(names, apkManagedQuarantine) {
		proof, err := readManagedHookPublication(journal, pub.Parent, pub.ExecutionSHA256, pub.Native, &pub.Hook)
		if err != nil {
			return err
		}
		if err := attestMovedAPKManagedHook(journal, apkManagedQuarantine, proof); err != nil {
			return err
		}
		allowed[apkManagedQuarantine] = true
	}
	return nil
}
