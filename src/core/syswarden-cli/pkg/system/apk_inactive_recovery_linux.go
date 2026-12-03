//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"

	"golang.org/x/sys/unix"
)

const apkInactiveRecoveryApproval = "inactive-recovery-approval.json"
const apkActiveRecoveryApproval = "active-recovery-approval.json"

func apkRecoveryApprovalName(active bool) string {
	if active {
		return apkActiveRecoveryApproval
	}
	return apkInactiveRecoveryApproval
}

func apkRecoveryContract(active bool) (string, string) {
	if active {
		return "syswarden-apk-active-recovery/v1", "finalize-witnessed-active-payload-result-with-runtime-activation-pending"
	}
	return "syswarden-apk-inactive-recovery/v1", "finalize-witnessed-inactive-result-without-native-replay"
}

// Recovery closes only an independently witnessed successful native result.
// Missing completion, failure debt or changed host state remains refused. This
// internal entry has no native runner and cannot activate or restore a runtime.
type apkInactiveRecoveryReview struct {
	Schema            string            `json:"schema"`
	ExecutionSHA256   string            `json:"execution_sha256"`
	PreparationSHA256 string            `json:"preparation_sha256"`
	EffectSHA256      string            `json:"effect_sha256"`
	Evidence          map[string]string `json:"evidence"`
	Action            string            `json:"action"`
}

func reviewAPKPreservationRecovery(authority *apkTerminalAuthority, active bool) ([]byte, error) {
	if authority == nil || authority.closed || authority.prepared == nil || !authority.prepared.plan.Policy.preservation() || authority.prepared.plan.Policy.activePreservation() != active || authority.plan.RuntimeActivationPending != active {
		return nil, errors.New("inactive APK recovery requires a verified inactive terminal result")
	}
	if _, err := authority.directory.root.Lstat("terminal-closed.json"); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.Join(errors.New("inactive APK recovery refuses an already closed terminal"), err)
	}
	evidence := make(map[string]string, len(authority.records))
	for name, raw := range authority.records {
		if name != apkRecoveryApprovalName(active) {
			evidence[name] = apkTransitionDigest(raw)
		}
	}
	schema, action := apkRecoveryContract(active)
	return apkExecutionJSON(apkInactiveRecoveryReview{
		Schema: schema, ExecutionSHA256: authority.digest,
		PreparationSHA256: authority.prepared.digest, EffectSHA256: authority.plan.EffectPlanSHA256,
		Evidence: evidence, Action: action,
	})
}

// The kernel must show the original coordinator's PID absent. A reused PID,
// zombie, unreadable procfs or any ambiguous observation conservatively refuses
// recovery. Nothing sends a signal or claims that a read error proves death.
func requireAPKCoordinatorAbsent(ctx context.Context, pid int) (result error) {
	if ctx == nil || pid <= 1 {
		return errors.New("APK recovery requires an original coordinator PID")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	file, err := proc.Open(".")
	if err != nil {
		return err
	}
	var fs unix.Statfs_t
	statErr := unix.Fstatfs(int(file.Fd()), &fs)
	closeErr := file.Close()
	if statErr != nil || closeErr != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return errors.Join(errors.New("APK recovery requires kernel procfs"), statErr, closeErr)
	}
	_, err = proc.Lstat(strconv.Itoa(pid))
	if !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("APK recovery requires the original coordinator to have exited"), err)
	}
	return ctx.Err()
}

func attestAPKInactiveRecoveryProcess(ctx context.Context, original nativeActivationBindingPlan, candidate NativeActivationCandidate, handoff apkNativeHandoffRecord) (func(context.Context, bool) error, error) {
	if _, err := apkPreservationCoordinatorRole(original, candidate, handoff.Coordinator); err != nil {
		return nil, errors.Join(errors.New("APK recovery coordinator is not bound to retained source or candidate authority"), err)
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK recovery requires original root credentials")
	}
	if err := candidate.VerifyInstalled(ctx); err != nil {
		return nil, err
	}
	installed, err := captureNativeActivationRuntime(ctx, "/opt/syswarden/bin", 0)
	if err != nil {
		return nil, err
	}
	process, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || process.Executable != installed.CLI || process.Executable.SHA256 != candidate.Review().CLISHA256 {
		return nil, errors.Join(errors.New("APK recovery must run the authenticated installed candidate"), err)
	}
	groups, err := os.Getgroups()
	if err != nil {
		return nil, err
	}
	verify := func(check context.Context, replaced bool) error {
		if !replaced || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
			return errors.New("APK recovery cannot act as the original execution coordinator")
		}
		currentGroups, err := os.Getgroups()
		if err != nil || !reflect.DeepEqual(groups, currentGroups) {
			return errors.Join(errors.New("APK recovery credentials changed"), err)
		}
		if err := requireAPKCoordinatorAbsent(check, handoff.Coordinator.PID); err != nil {
			return err
		}
		current, err := observeAPKNativeProcess(check, os.Getpid())
		if err != nil || current != process {
			return errors.Join(errors.New("APK recovery process changed"), err)
		}
		installed, err := captureNativeActivationRuntime(check, "/opt/syswarden/bin", 0)
		if err != nil || installed.CLI != process.Executable {
			return errors.Join(errors.New("APK recovery installed coordinator changed"), err)
		}
		return candidate.VerifyInstalled(check)
	}
	return verify, verify(ctx, true)
}

// Unlike execution custody, this reconstructed owner never adopts the newly
// installed package as the source. Original effects and source identity come
// from the retained authenticated preparation. The terminal reader checks all
// native acknowledgments, the complete payload and dependency preservation.
func openAPKInactiveRecoveryCustody(ctx context.Context, prepared *verifiedPreparedAPKTransition, digest string, services apkInactiveCustodyServices, process func(context.Context, nativeActivationBindingPlan, NativeActivationCandidate, apkNativeHandoffRecord) (func(context.Context, bool) error, error)) (*apkInactiveCustody, error) {
	return openAPKPreservationRecoveryCustody(ctx, prepared, digest, services, process, false)
}

func openAPKPreservationRecoveryCustody(ctx context.Context, prepared *verifiedPreparedAPKTransition, digest string, services apkInactiveCustodyServices, process func(context.Context, nativeActivationBindingPlan, NativeActivationCandidate, apkNativeHandoffRecord) (func(context.Context, bool) error, error), active bool) (_ *apkInactiveCustody, result error) {
	if ctx == nil || prepared == nil || prepared.closed || !prepared.locked || !prepared.plan.Policy.preservation() || prepared.plan.Policy.activePreservation() != active || !validSHA256(digest) || services.hold == nil || services.observe == nil || services.installed == nil || process == nil {
		return nil, errors.New("APK recovery requires exact inactive preparation and independent observers")
	}
	raw, err := apkTerminalEffectReader(prepared)()
	if err != nil {
		return nil, err
	}
	original, err := verifyAPKTerminalEffectPlan(raw, prepared)
	if err != nil {
		return nil, err
	}
	directory, err := openExistingPinnedServiceDirectory(filepath.Join(prepared.services.root, "execution-"+digest))
	if err != nil {
		return nil, err
	}
	handoffRaw, readErr := readAPKTransitionBytes(directory, "native-handoff.json", 16384)
	closeErr := closeAPKExecutionDirectory(directory)
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	var handoff apkNativeHandoffRecord
	if decodeAPKTransitionJSON(handoffRaw, &handoff) != nil || !validAPKNativeHandoffRecord(handoff) || handoff.PlanSHA256 != digest {
		return nil, errors.New("APK recovery handoff differs from the approved execution")
	}
	source, err := process(ctx, original, prepared.capability, handoff)
	if err != nil || source == nil {
		return nil, errors.Join(errors.New("APK recovery process authority is unavailable"), err)
	}
	owner := &apkInactiveCustody{preparationSHA256: prepared.digest, executionSHA256: digest, effectSHA256: prepared.plan.EffectPlanSHA256, original: original, candidate: prepared.capability, observe: services.observe, source: source, installed: services.installed}
	defer func() {
		if result != nil {
			result = errors.Join(result, owner.Close())
		}
	}()
	owner.lease, err = services.hold(ctx, original.RuntimePolicy)
	if err != nil {
		return nil, err
	}
	owner.observe = owner.withCronObservation(owner.observe)
	if err := owner.Revalidate(ctx, true); err != nil {
		return nil, err
	}
	return owner, nil
}

type apkInactiveRecoveryOwnerFactory func(context.Context, *verifiedPreparedAPKTransition, string) (*apkInactiveCustody, error)

func productionAPKInactiveRecoveryOwner(nft func(context.Context) (string, error)) apkInactiveRecoveryOwnerFactory {
	return func(ctx context.Context, prepared *verifiedPreparedAPKTransition, digest string) (*apkInactiveCustody, error) {
		return openAPKInactiveRecoveryCustody(ctx, prepared, digest, productionAPKInactiveCustodyServices(nft), attestAPKInactiveRecoveryProcess)
	}
}

// An empty approval performs read-only planning. Applying requires the digest
// of this distinct recovery review, never the original execution digest alone.
// The explicit inactive operator path supplies fixed production observers.
func recoverAPKInactiveTransition(ctx context.Context, digest, approval string, keys map[string]ed25519.PublicKey, attest installedVersionAttestor, services apkTransitionServices, open apkInactiveRecoveryOwnerFactory) ([]byte, error) {
	return recoverAPKPreservationTransition(ctx, digest, approval, keys, attest, services, open, false)
}

func recoverAPKPreservationTransition(ctx context.Context, digest, approval string, keys map[string]ed25519.PublicKey, attest installedVersionAttestor, services apkTransitionServices, open apkInactiveRecoveryOwnerFactory, active bool) (review []byte, result error) {
	if ctx == nil || !validSHA256(digest) || open == nil || approval != "" && !validSHA256(approval) {
		return nil, errors.New("APK inactive recovery requires an exact execution and recovery review")
	}
	var owner *apkInactiveCustody
	defer func() { result = errors.Join(result, owner.Close()) }()
	factory := func(check context.Context, prepared *verifiedPreparedAPKTransition) (apkTerminalBoundary, error) {
		if owner != nil {
			return nil, errors.New("APK recovery cannot reacquire publication custody")
		}
		var err error
		owner, err = open(check, prepared, digest)
		if err != nil || owner == nil {
			return nil, errors.Join(errors.New("APK recovery publication custody unavailable"), err)
		}
		return openAPKTerminalLifecycleWith(check, prepared, apkTerminalEffectReader(prepared), owner.observe, func(check context.Context) error { return owner.Revalidate(check, true) })
	}
	if approval == "" {
		authority, err := inspectAPKTransitionTerminal(ctx, digest, keys, attest, services, factory)
		if err != nil {
			return nil, err
		}
		review, err = reviewAPKPreservationRecovery(authority, active)
		return review, errors.Join(err, authority.Close())
	}
	authorize := func(authority *apkTerminalAuthority) error {
		var err error
		review, err = reviewAPKPreservationRecovery(authority, active)
		if err != nil {
			return err
		}
		if apkTransitionDigest(review) != approval {
			return errors.New("APK recovery approval differs from the current independent review")
		}
		if err := authority.Revalidate(ctx); err != nil {
			return err
		}
		if err := writeAPKTerminalExact(authority.directory, apkRecoveryApprovalName(active), review); err != nil {
			return err
		}
		authority.records[apkRecoveryApprovalName(active)] = review
		return authority.Revalidate(ctx)
	}
	publish := func(check context.Context, path string, identity apkTransitionIdentity, intent, closure []byte) error {
		if owner == nil {
			return errors.New("APK recovery lost publication custody")
		}
		if err := owner.Revalidate(check, true); err != nil {
			return err
		}
		if err := owner.Close(); err != nil {
			return err
		}
		return publishAPKTerminalClosure(check, path, identity, intent, closure)
	}
	result = finalizeAPKTransitionAuthorized(ctx, digest, keys, attest, services, factory, writeAPKTransitionBytes, publish, authorize)
	return review, result
}

// This record is also bound by the final positive closure. Historical closures
// without recovery keep their original bytes and omit the optional hash.
func apkInactiveRecoveryEvidenceLimits() map[string]int64 {
	return map[string]int64{
		"execution-plan.json":             1 << 20,
		"execution-approval.json":         4096,
		"armed.json":                      4096,
		"native-started.json":             4096,
		"observed.json":                   4096,
		"completed.json":                  4096,
		"resources-closed.json":           4096,
		"post-attestation.json":           16384,
		"native-handoff.json":             16384,
		"native-result.json":              16384,
		"native-output.txt":               1 << 20,
		"native-child.json":               16384,
		"native-hook-pre-commit.json":     16384,
		"native-hook-pre-upgrade.json":    16384,
		"native-hook-post-upgrade.json":   16384,
		"native-hook-post-commit.json":    16384,
		"native-post-commit-database.txt": maximumAPKInstalledDatabaseSize,
	}
}

// Every recovered-result consumer reopens the complete approved evidence set.
// The reader also retains file identities for later revalidation under its own
// custody. A closure hash alone cannot hide changed or substituted evidence.
func validateAPKInactiveRecoveryApproval(raw []byte, digest string, plan apkExecutionPlan, read func(string, int64) ([]byte, error)) error {
	if read == nil {
		return errors.New("APK inactive recovery evidence reader is unavailable")
	}
	limits := apkInactiveRecoveryEvidenceLimits()
	if plan.RecoveryPreCommitRequired {
		limits["original-runtime.json"] = 1 << 20
	}
	var review apkInactiveRecoveryReview
	schema, action := apkRecoveryContract(plan.RuntimeActivationPending)
	if decodeAPKTransitionJSON(raw, &review) != nil || review.Schema != schema || review.ExecutionSHA256 != digest || review.PreparationSHA256 != plan.PreparationSHA256 || review.EffectSHA256 != plan.EffectPlanSHA256 || review.Action != action || len(review.Evidence) != len(limits) || review.Evidence["execution-plan.json"] != digest {
		return errors.New("APK inactive recovery approval is inconsistent")
	}
	for name, digest := range review.Evidence {
		if _, known := limits[name]; !known || !validSHA256(digest) {
			return errors.New("APK inactive recovery evidence binding is invalid")
		}
	}
	canonical, err := apkExecutionJSON(review)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errors.Join(errors.New("APK inactive recovery approval is not canonical"), err)
	}
	for name, limit := range limits {
		current, err := read(name, limit)
		if err != nil || apkTransitionDigest(current) != review.Evidence[name] {
			return errors.Join(errors.New("APK inactive recovery approved evidence changed"), err)
		}
	}
	return nil
}

// Keep active and inactive recovery records disjoint even when an adversarial
// extra record has matching content. Both consumers bind the exact execution.
func readAPKPreservationRecoveryApproval(plan apkExecutionPlan, read func(string, int64) ([]byte, error)) ([]byte, error) {
	if read == nil {
		return nil, errors.New("APK recovery evidence reader is unavailable")
	}
	if _, err := read(apkRecoveryApprovalName(!plan.RuntimeActivationPending), 16384); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.Join(errors.New("APK recovery record has a different lifecycle mode"), err)
	}
	return read(apkRecoveryApprovalName(plan.RuntimeActivationPending), 16384)
}
