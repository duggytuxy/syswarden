//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
)

type apkPreExclusionReview struct {
	Schema             string                           `json:"schema"`
	ExecutionSHA256    string                           `json:"execution_sha256"`
	PreparationSHA256  string                           `json:"preparation_sha256"`
	Action             string                           `json:"action"`
	Original           nativeActivationRuntimeFile      `json:"original"`
	Evidence           map[string]string                `json:"evidence"`
	EvidenceIdentities map[string]apkTransitionIdentity `json:"evidence_identities,omitempty"`
}

func recoverAPKPreExclusion(ctx context.Context, digest, approvalSHA string, keys map[string]ed25519.PublicKey, attest installedVersionAttestor, services apkTransitionServices, custody apkInactiveCustodyServices, active bool) (review []byte, handled bool, result error) {
	if ctx == nil || !validSHA256(digest) || approvalSHA != "" && !validSHA256(approvalSHA) {
		return nil, true, errors.New("APK source recovery requires exact execution and separate review")
	}
	directory, err := openExistingPinnedServiceDirectory(filepath.Join(services.root, "execution-"+digest))
	if err != nil {
		return nil, true, err
	}
	committed := false
	defer func() { result = errors.Join(result, closeAPKRecoveryObserver(directory, committed)) }()
	planRaw, err := readAPKTransitionBytes(directory, "execution-plan.json", 1<<20)
	if err != nil {
		return nil, true, err
	}
	var plan apkExecutionPlan
	if decodeAPKTransitionJSON(planRaw, &plan) != nil || apkTransitionDigest(planRaw) != digest || plan.Schema != apkExecutionSchema || plan.ProductAccepted {
		return nil, true, errors.New("APK source recovery execution is not exact")
	}
	if plan.SourceExecutableFence == "" {
		return nil, false, nil
	}
	if _, err := directory.root.Lstat("native-started.json"); err == nil {
		return nil, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, true, err
	}
	if _, err := directory.root.Lstat("source-fence-intent.json"); err == nil {
		return nil, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, true, err
	}
	if _, err := directory.root.Lstat("native-gate-publication.json"); errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	} else if err != nil {
		return nil, true, err
	}
	if plan.SourceExecutableFence != nativeHistoricalExecutionFence || plan.RuntimeActivationPending != active {
		return nil, true, errors.New("APK source recovery mode or exclusion contract differs")
	}
	if err := apkPreExclusionUnattempted(directory); err != nil {
		return nil, true, err
	}
	if _, err := directory.root.Lstat("pre-exclusion-closed.json"); !errors.Is(err, os.ErrNotExist) {
		return nil, true, errors.Join(errors.New("APK pre-exclusion recovery is already closed or ambiguous"), err)
	}
	journal, err := captureAPKRecoveryJournal(ctx, directory, false)
	if err != nil {
		return nil, true, err
	}
	defer func() { result = errors.Join(result, journal.Close()) }()
	resourcesClosed := false
	prepared, err := openRetainedAPKTransition(ctx, plan.PreparationSHA256, keys, attest, services, false)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, prepared.Close())
		}
	}()
	journal.parent = func() error {
		if prepared.closed || !prepared.locked {
			return errors.New("APK recovery lost its preparation lock")
		}
		return attestRetainedDirectoryParent(services.root, prepared.parent, false)
	}
	effectsRaw, err := apkTerminalEffectReader(prepared)()
	if err != nil {
		return nil, true, err
	}
	effects, err := verifyAPKTerminalEffectPlan(effectsRaw, prepared)
	if err != nil {
		return nil, true, err
	}
	if !effects.RuntimePolicy.preservation() || effects.RuntimePolicy.activePreservation() != active || plan.EffectPlanSHA256 != prepared.plan.EffectPlanSHA256 || plan.CandidateSHA256 != prepared.plan.Artifact.SHA256 || plan.CandidateCLISHA256 != prepared.plan.CandidateCLISHA256 || plan.CandidateCapabilitySHA256 != prepared.plan.CandidateCapabilitySHA256 {
		return nil, true, errors.New("APK source recovery differs from authenticated retained preparation")
	}
	if present, err := apkCandidateCronWriter(prepared.plan.Inventory); err != nil || !present {
		return nil, true, errors.Join(errors.New("APK source recovery candidate lacks the exact scheduling lock"), err)
	}
	if err := apkOriginalCronWriterAbsent(prepared.snapshot, prepared.plan.PackageName, prepared.plan.InstalledVersion); err != nil {
		return nil, true, err
	}
	executionApprovalRaw, err := readAPKTransitionBytes(directory, "execution-approval.json", 4096)
	if err != nil {
		return nil, true, err
	}
	var executionApproval apkExecutionApproval
	if decodeAPKTransitionJSON(executionApprovalRaw, &executionApproval) != nil || executionApproval != (apkExecutionApproval{apkExecutionSchema, "explicit-native-execution", digest, plan.EffectPlanSHA256}) {
		return nil, true, errors.New("APK source recovery lacks original execution approval")
	}
	publication, publicationRaw, err := readAPKPreExclusionPublication(directory, digest, plan, executionApprovalRaw)
	if err != nil {
		return nil, true, err
	}
	publicationSHA := apkTransitionDigest(publicationRaw)
	helper, err := openAPKExecutionHelper(directory, plan.CandidateCLISHA256)
	if err != nil {
		return nil, true, err
	}
	helperInfo, statErr := helper.Stat()
	closeErr := helper.Close()
	if statErr != nil || closeErr != nil {
		return nil, true, errors.Join(statErr, closeErr)
	}
	if publication.Helper != (nativeActivationRuntimeFile{apkTransitionStat(helperInfo.Sys().(*syscall.Stat_t)), plan.CandidateCLISHA256}) {
		return nil, true, errors.New("APK pre-exclusion helper differs from original publication")
	}
	if candidate, err := apkPreservationCoordinatorRole(effects, prepared.capability, publication.Coordinator); err != nil || !candidate {
		return nil, true, errors.Join(errors.New("APK pre-exclusion original coordinator was not the authenticated candidate"), err)
	}
	if err := requireAPKCoordinatorAbsent(ctx, publication.Coordinator.PID); err != nil {
		return nil, true, err
	}
	original, err := apkHistoricalOriginalCLI(plan)
	if err != nil || original != effects.Installed.CLI {
		return nil, true, errors.Join(errors.New("APK pre-exclusion original payload differs from reviewed effects"), err)
	}
	// This is a temporary observation lease over the unchanged exact inode. There
	// is no persisted exclusion intent, permission change or restoration action.
	unchanged := nativeHistoricalExecutableIntent{Schema: "syswarden-native-executable-fence/v1", Contract: nativeHistoricalExecutionFence, Path: qualificationPackageCLIPath, Original: original, FencedMode: original.Identity.Mode}
	executable, err := openNativeHistoricalRestorationAt(ctx, services.hostRoot, unchanged)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, executable.Close())
		}
	}()
	if executable.fenced != original {
		return nil, true, errors.New("APK pre-exclusion source already changed before its declared boundary")
	}
	ctx = withHistoricalNativeObservation(ctx, executable)
	currentProcess, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, true, err
	}
	if candidate, err := apkPreservationCoordinatorRole(effects, prepared.capability, currentProcess); err != nil || !candidate {
		return nil, true, errors.Join(errors.New("APK pre-exclusion recovery requires an authenticated external candidate"), err)
	}
	database, err := openAPKDatabaseLock(ctx, services.hostRoot, plan.DatabaseLock, true)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, database.Close())
		}
	}()
	ctx = withAPKHistoricalSource(ctx, prepared.candidate.historicalSource)
	source, err := custody.source(ctx, effects, prepared.capability)
	if err != nil {
		return nil, true, err
	}
	writer := &apkHistoricalWriter{host: services.hostRoot, original: original, coordinator: currentProcess, cron: &nativeCronWriterCustody{historical: executable, acquire: func() (nativeCronWriterLease, error) {
		return nil, errors.New("APK pre-exclusion recovery never admits candidate payload")
	}}}
	lease, err := custody.hold(context.WithValue(ctx, apkHistoricalWriterKey{}, writer), effects.RuntimePolicy)
	if err != nil {
		return nil, true, err
	}
	owner := &apkInactiveCustody{preparationSHA256: prepared.digest, executionSHA256: digest, effectSHA256: plan.EffectPlanSHA256, original: effects, candidate: prepared.capability, lease: lease, observe: custody.observe, source: source, installed: custody.installed}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, owner.Close())
		}
	}()
	originals, err := reopenAPKOriginalPayloadAt(ctx, services.hostRoot, filepath.Join(services.root, "execution-"+digest), plan.OriginalPayload, plan.OriginalPayloadSHA256)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, originals.Close())
		}
	}()
	hooks, err := openExistingPinnedServiceDirectory(filepath.Join(services.hostRoot, apkTransitionGateDirectory))
	if err != nil {
		return nil, true, err
	}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, closeAPKExecutionDirectory(hooks))
		}
	}()
	liveCheck := func() error {
		if err := errors.Join(ctx.Err(), executable.Validate(false), apkPreExclusionUnattempted(directory), requireAPKCoordinatorAbsent(ctx, publication.Coordinator.PID), database.Revalidate(ctx), owner.Revalidate(ctx, false), originals.RevalidateSource(ctx), originals.RevalidateRetained(ctx)); err != nil {
			return err
		}
		if executable.fenced != original {
			return errors.New("APK pre-exclusion source permissions or identity changed")
		}
		installed, err := attest(ctx, prepared.candidate.target, prepared.candidate.uid)
		if err != nil || installed.version != prepared.plan.InstalledVersion || installed.cliSHA256 != prepared.plan.InstalledCLISHA256 {
			return errors.Join(errors.New("APK pre-exclusion source registration changed"), err)
		}
		snapshot, err := captureAPKTransitionHost(ctx, services.hostRoot)
		if err != nil || !reflect.DeepEqual(snapshot, prepared.snapshot) {
			return errors.Join(errors.New("APK pre-exclusion source or administrator configuration changed"), err)
		}
		process, err := observeAPKNativeProcess(ctx, os.Getpid())
		if err != nil || process != currentProcess {
			return errors.Join(errors.New("APK pre-exclusion recovery coordinator changed"), err)
		}
		confirmed, confirmedRaw, err := readAPKPreExclusionPublication(directory, digest, plan, executionApprovalRaw)
		if err != nil || !reflect.DeepEqual(confirmed, publication) || apkTransitionDigest(confirmedRaw) != publicationSHA {
			return errors.Join(errors.New("APK pre-exclusion publication authority changed"), err)
		}
		if err := verifyAPKPublicationParent(prepared.parent, publication.Dispatcher.Parent); err != nil {
			return err
		}
		if err := inspectAPKPreExclusionGate(prepared.parent, directory, publication.Dispatcher, publicationSHA, 0700); err != nil {
			return err
		}
		return attestAPKPreExclusionHooks(ctx, services.hostRoot, hooks, directory, plan, publication, publicationSHA)
	}
	check := func() error {
		if err := journal.Revalidate(ctx); err != nil {
			return err
		}
		if err := liveCheck(); err != nil {
			return err
		}
		return journal.RevalidateNames(ctx)
	}
	closeResources := func() error {
		if resourcesClosed {
			return nil
		}
		resourcesClosed = true
		return errors.Join(closeAPKExecutionDirectory(hooks), originals.Close(), owner.Close(), database.Close(), executable.Close(), journal.Close(), prepared.Close())
	}

	if err := check(); err != nil {
		return nil, true, err
	}
	evidence := journal.original
	if err := validateAPKHistoricalUnattemptedEvents(directory, digest, apkTransitionDigest(executionApprovalRaw), evidence["native-handoff.json"], plan, original); err != nil {
		return nil, true, err
	}
	review, err = apkExecutionJSON(apkPreExclusionReview{apkGatePublicationSchema, digest, prepared.digest, apkPreExclusionAction, original, evidence, journal.EvidenceIdentities()})
	if err != nil {
		return nil, true, err
	}
	if err := check(); err != nil {
		return nil, true, err
	}
	if approvalSHA == "" {
		return review, true, nil
	}
	if apkTransitionDigest(review) != approvalSHA {
		return nil, true, errors.New("APK pre-exclusion recovery requires fresh exact separate approval")
	}
	if err := writeAPKTerminalExact(directory, "pre-exclusion-approval.json", review); err != nil {
		return nil, true, err
	}
	if err := journal.Admit(ctx, "pre-exclusion-approval.json", review); err != nil {
		return nil, true, err
	}
	for _, gate := range []struct {
		parent      *pinnedServiceDirectory
		publication apkGatePublication
		mode        os.FileMode
	}{{prepared.parent, publication.Dispatcher, 0700}, {hooks, publication.Hook, 0755}} {
		if err := check(); err != nil {
			return nil, true, err
		}
		if err := retireAPKPreExclusionGateGuarded(ctx, gate.parent, directory, gate.publication, publicationSHA, gate.mode, liveCheck, func(name string, raw []byte) error {
			if err := journal.Admit(ctx, name, raw); err != nil {
				return err
			}
			return check()
		}); err != nil {
			return nil, true, err
		}
		retired, absent, err := apkPreExclusionGateRecordNames(gate.publication.Name)
		if err != nil {
			return nil, true, err
		}
		for _, name := range []string{retired, absent} {
			raw, err := readAPKTransitionBytes(directory, name, 16384)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, true, err
			}
			if err := journal.Admit(ctx, name, raw); err != nil {
				return nil, true, err
			}
		}

	}
	if err := check(); err != nil {
		return nil, true, err
	}
	records := make(map[string]string, len(evidence)+3)
	for name, value := range evidence {
		records[name] = value
	}
	records["pre-exclusion-approval.json"] = apkTransitionDigest(review)
	for _, gate := range []apkGatePublication{publication.Dispatcher, publication.Hook} {
		retire, absent, _ := apkPreExclusionGateRecordNames(gate.Name)
		found := 0
		for _, name := range []string{retire, absent} {
			raw, err := readAPKTransitionBytes(directory, name, 16384)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, true, err
			}
			records[name] = apkTransitionDigest(raw)
			found++
		}
		if found != 1 {
			return nil, true, errors.New("APK pre-exclusion retirement lacks one exact positive outcome")
		}
	}
	closed, err := apkExecutionJSON(nativeUpdateSourceRestorationClosed{apkGatePublicationSchema, digest, apkPreExclusionAction, records})
	if err != nil {
		return nil, true, err
	}
	// Keep the exact source write exclusion, native database and policy leases
	// through the durable pending boundary. Positive closure follows successful
	// release of every resource and retains any reported failure as debt.
	if err := check(); err != nil {
		return nil, true, err
	}
	closureCheck := func() error {
		return errors.Join(check(), requireAPKRecoveryGateAbsence(prepared.parent, directory, "active-hook", "pre-exclusion-retire-dispatcher.json"), requireAPKRecoveryGateAbsence(hooks, directory, apkTransitionGateName, "pre-exclusion-retire-gate.json"))
	}
	if err := completeAPKRecoveryClosure(ctx, journal, "pre-exclusion-closed.json", closed, closureCheck, closeResources); err != nil {
		return nil, true, err
	}
	committed = true
	return review, true, nil
}
