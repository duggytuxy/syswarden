//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"

	"syswarden-cli/config"
)

const nativeRepairRecoveryPurpose = "explicit-native-repair-recovery-without-replay"

type nativeRepairRecovery struct {
	Schema                       string                   `json:"schema"`
	ExecutionSHA256              string                   `json:"execution_sha256"`
	Purpose                      string                   `json:"purpose"`
	Action                       string                   `json:"action"`
	Observation                  nativeUpdateObservation  `json:"observation"`
	Registration                 nativeRepairRegistration `json:"registration"`
	Evidence                     map[string]string        `json:"evidence"`
	ActivationAuthorityUnchanged bool                     `json:"activation_authority_unchanged"`
}
type nativeRepairCancelled struct {
	Schema                       string `json:"schema"`
	ExecutionSHA256              string `json:"execution_sha256"`
	RecoverySHA256               string `json:"recovery_sha256"`
	ActivationAuthorityUnchanged bool   `json:"activation_authority_unchanged"`
}

func nativeRepairRecoveryEvidenceNames(action string, phases []string) []string {
	names := []string{"execution-plan.json", "execution-approval.json"}
	if action == "finalize-positive-result" {
		names = append(names, "armed.json", "native-started.json", "native-result.json", "native-output.log")
		for _, phase := range phases {
			names = append(names, "native-hook-"+phase+".json")
		}
	}
	return names
}

func validateNativeRepairRecovery(record nativeRepairRecovery, digest string, execution nativeRepairExecution, action string, observed nativeUpdateObservation, evidence map[string]string) error {
	if action != "cancel-unattempted-approval" && action != "finalize-positive-result" || record.Schema != "syswarden-native-repair-recovery/v1" || record.ExecutionSHA256 != digest || record.Purpose != nativeRepairRecoveryPurpose || record.Action != action || !record.ActivationAuthorityUnchanged || record.Registration != execution.Registration || !reflect.DeepEqual(record.Observation, observed) {
		return errors.New("native repair recovery review changed its exact action or preserved state")
	}
	if err := attestNativeRepairObservation(execution.Source.Observation, record.Observation, execution.Source.Mode, action == "finalize-positive-result"); err != nil {
		return err
	}
	names := nativeRepairRecoveryEvidenceNames(action, execution.phases())
	if len(record.Evidence) != len(names) {
		return errors.New("native repair recovery evidence is incomplete or foreign")
	}
	for _, name := range names {
		if !validSHA256(evidence[name]) || record.Evidence[name] != evidence[name] {
			return errors.New("native repair recovery evidence differs from original execution")
		}
	}
	return nil
}

func nativeRepairRecoveryInventory(directory *pinnedServiceDirectory, positive bool, phases []string) error {
	required := []string{"execution-plan.json", "execution-approval.json"}
	optional := []string{"recovery-approval.json"}
	if positive {
		required = append(required, nativeRepairHelper, "armed.json", "native-started.json", "native-result.json", "native-output.log")
		for _, phase := range phases {
			required = append(required, "native-hook-"+phase+".json")
		}
		optional = append(optional, "observed.json", "registration.json", "resources-closed.json", nativeRepairSocket)
	}
	names := append([]string(nil), required...)
	for _, name := range optional {
		if _, err := directory.root.Lstat(name); err == nil {
			names = append(names, name)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nativeRepairRequireInventory(directory, names)
}

func nativeRepairResourcesAbsent(root, directory *pinnedServiceDirectory) error {
	for _, entry := range []struct {
		directory *pinnedServiceDirectory
		name      string
	}{{root, "active-hook"}, {directory, nativeRepairSocket}} {
		if _, err := entry.directory.root.Lstat(entry.name); !errors.Is(err, os.ErrNotExist) {
			return errors.New("native repair resource absence is uncertain")
		}
	}
	return nil
}

// Recovery host custody remains private and is created only after authenticated
// admission. It carries observation/preservation operations, never native replay.
type nativeRepairRecoveryCustody struct {
	observe      func(context.Context) (nativeUpdateObservation, error)
	registration func(context.Context) (nativeRepairRegistration, error)
	revalidate   func(context.Context) error
	preserve     func(context.Context) error
	close        func() error
}

type nativeRepairRecoveryControl struct {
	inspectPartial func() (nativeRepairPartialDiagnostic, error)
	hold           func(context.Context, nativeRepairExecution, bool) (*nativeRepairRecoveryCustody, error)
	otherDebt      func(context.Context, string) error
	completedDebt  func(context.Context) error
}

// RecoverNativeRepair never invokes dpkg. It can cancel only an exact approval
// retained before any helper publication, or finalize positively witnessed work.
func RecoverNativeRepair(ctx context.Context, digest, approval string, nft func(context.Context) (string, error)) (_ *NativeRepairReview, result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if !validSHA256(digest) || approval != "" && !validSHA256(approval) || nft == nil {
		return nil, errors.New("native repair recovery requires an exact execution and separate optional review approval")
	}
	updateRoot, err := openNativeUpdateRoot(false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(updateRoot)) }()
	repairRoot, err := openNativeRepairRoot(false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(repairRoot)) }()
	debtErr := config.VerifyNativeRepairRecoveryOtherDebt(ctx, digest)
	if debtErr != nil && (approval != "" || !errors.Is(debtErr, config.ErrNativeRepairOriginActiveDispatcher)) {
		return nil, debtErr
	}
	directory, preparation, _, execution, err := loadNativeRepairExecution(ctx, updateRoot, digest)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, closeAPKExecutionDirectory(directory), closeAPKExecutionDirectory(preparation))
	}()
	if debtErr != nil {
		// A historical origin and a failed repair share the dispatcher path.
		// This branch can return only an error, including a verified diagnosis.
		if err := nativeRepairRequireInventory(directory, nativeRepairPartialNames[:]); err != nil {
			return nil, debtErr
		}
		diagnosis, err := inspectNativeRepairPartial(ctx, updateRoot, repairRoot, directory, preparation, digest, execution)
		if err != nil {
			return nil, errors.Join(debtErr, err)
		}
		return nil, diagnosis
	}
	return recoverNativeRepairAfterAdmission(ctx, updateRoot, directory, digest, approval, execution, nativeRepairRecoveryControl{
		inspectPartial: func() (nativeRepairPartialDiagnostic, error) {
			return inspectNativeRepairPartial(ctx, updateRoot, repairRoot, directory, preparation, digest, execution)
		},
		hold: func(ctx context.Context, execution nativeRepairExecution, positive bool) (*nativeRepairRecoveryCustody, error) {
			return holdNativeRepairRecoveryCustody(ctx, execution, positive, nft)
		},
		otherDebt: config.VerifyNativeRepairRecoveryOtherDebt, completedDebt: config.VerifyNativeUpdateDebt,
	})
}

// Tests exercise filesystem/controller transitions after authenticated admission.
// The public entry point alone owns locked roots and signed-origin rehydration.
func recoverNativeRepairAfterAdmission(ctx context.Context, updateRoot, directory *pinnedServiceDirectory, digest, approval string, execution nativeRepairExecution, control nativeRepairRecoveryControl) (_ *NativeRepairReview, result error) {
	if ctx == nil || updateRoot == nil || directory == nil || control.hold == nil || control.otherDebt == nil || control.completedDebt == nil || !validSHA256(digest) || approval != "" && !validSHA256(approval) {
		return nil, errors.New("native repair recovery controller admission is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, name := range []string{"terminal-closed.json", "recovery-closed.json"} {
		if _, err := directory.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("native repair recovery refuses an already closed or ambiguous execution")
		}
	}
	positive := false
	if _, err := directory.root.Lstat("native-result.json"); err == nil {
		positive = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := nativeRepairRecoveryInventory(directory, positive, execution.phases()); err != nil {
		if positive && control.inspectPartial != nil && nativeRepairRequireInventory(directory, nativeRepairPartialNames[:]) == nil {
			diagnostic, inspectErr := control.inspectPartial()
			if inspectErr != nil {
				return nil, errors.Join(err, inspectErr)
			}
			return nil, diagnostic
		}
		return nil, err
	}
	var armed nativeRepairArmed
	var err error
	action := "cancel-unattempted-approval"
	if positive {
		var completed nativeRepairNativeResult
		armed, completed, _, err = inspectNativeRepairPositiveRecords(ctx, directory, digest, execution)
		if err != nil {
			return nil, err
		}
		if err := requireAPKCoordinatorAbsent(ctx, completed.Native.PID); err != nil {
			return nil, err
		}
		if err := requireAPKCoordinatorAbsent(ctx, armed.Coordinator.PID); err != nil {
			return nil, err
		}
		action = "finalize-positive-result"
	} else {
		var original nativeRepairApproval
		if _, err := nativeUpdateRead(directory, "execution-approval.json", &original); err != nil {
			return nil, err
		}
		if original != (nativeRepairApproval{"syswarden-native-repair-approval/v1", digest, nativeRepairApprovalPurpose}) {
			return nil, errors.New("native repair cancellation lacks the exact original approval")
		}
		if err := nativeRepairResourcesAbsent(updateRoot, directory); err != nil {
			return nil, err
		}
	}
	custody, err := control.hold(ctx, execution, positive)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, custody.close()) }()
	observed, err := custody.observe(ctx)
	if err != nil {
		return nil, err
	}
	if err := attestNativeRepairObservation(execution.Source.Observation, observed, execution.Source.Mode, positive); err != nil {
		return nil, err
	}
	registration, err := custody.registration(ctx)
	if err != nil || registration != execution.Registration {
		return nil, errors.Join(errors.New("native repair recovery registration differs from original review"), err)
	}
	evidence := map[string]string{}
	for _, name := range nativeRepairRecoveryEvidenceNames(action, execution.phases()) {
		raw, err := readAPKTransitionBytes(directory, name, 16<<20)
		if err != nil {
			return nil, err
		}
		evidence[name] = apkTransitionDigest(raw)
	}
	record := nativeRepairRecovery{"syswarden-native-repair-recovery/v1", digest, nativeRepairRecoveryPurpose, action, observed, registration, evidence, true}
	if err := validateNativeRepairRecovery(record, digest, execution, action, observed, evidence); err != nil {
		return nil, err
	}
	raw, err := apkExecutionJSON(record)
	if err != nil {
		return nil, err
	}
	review := &NativeRepairReview{SHA256: apkTransitionDigest(raw), Record: raw, ActivationAuthorityUnchanged: true}
	if positive {
		for _, entry := range []struct {
			name  string
			value any
		}{{"observed.json", &observed}, {"registration.json", &registration}} {
			if _, err := directory.root.Lstat(entry.name); err == nil {
				retained, err := readAPKTransitionBytes(directory, entry.name, 16<<20)
				expected, encodeErr := apkExecutionJSON(entry.value)
				if err != nil || encodeErr != nil || !bytes.Equal(retained, expected) {
					return nil, errors.New("native repair recovery differs from retained terminal observation")
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		if _, err := directory.root.Lstat("resources-closed.json"); err == nil {
			var resources nativeRepairResourcesClosed
			if _, err := nativeUpdateRead(directory, "resources-closed.json", &resources); err != nil {
				return nil, err
			}
			if resources != (nativeRepairResourcesClosed{"syswarden-native-repair-resources-closed/v1", digest, true, true, true}) {
				return nil, errors.New("native repair recovery resource closure differs")
			}
			if err := nativeRepairResourcesAbsent(updateRoot, directory); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if err := custody.revalidate(ctx); err != nil {
		return nil, err
	}
	if err := control.otherDebt(ctx, digest); err != nil {
		return nil, err
	}
	if retained, err := readAPKTransitionBytes(directory, "recovery-approval.json", 16<<20); err == nil {
		if !bytes.Equal(retained, raw) {
			return nil, errors.New("native repair recovery approval belongs to different current evidence")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if approval == "" {
		return review, nil
	}
	if approval != review.SHA256 {
		return nil, errors.New("native repair recovery approval differs from independently observed exact review")
	}
	if _, err := directory.root.Lstat("recovery-approval.json"); errors.Is(err, os.ErrNotExist) {
		if err := writeAPKTransitionBytes(directory, "recovery-approval.json", raw); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if positive {
		for _, entry := range []struct {
			name  string
			value any
		}{{"observed.json", observed}, {"registration.json", registration}} {
			if _, err := directory.root.Lstat(entry.name); errors.Is(err, os.ErrNotExist) {
				if err := nativeUpdateWrite(directory, entry.name, entry.value); err != nil {
					return nil, err
				}
			} else if err != nil {
				return nil, err
			}
		}
		if err := closeNativeRepairResources(ctx, updateRoot, directory, digest, execution, armed); err != nil {
			return nil, err
		}
		if err := custody.preserve(ctx); err != nil {
			return nil, err
		}
		if err := publishNativeRepairClosure(ctx, directory, digest, execution); err != nil {
			return nil, err
		}
	} else {
		if err := nativeRepairRequireInventory(directory, []string{"execution-plan.json", "execution-approval.json", "recovery-approval.json"}); err != nil {
			return nil, err
		}
		if err := nativeRepairResourcesAbsent(updateRoot, directory); err != nil {
			return nil, err
		}
		if err := custody.preserve(ctx); err != nil {
			return nil, err
		}
		if err := publishNativeRepairCancellation(ctx, directory, digest, execution, record); err != nil {
			return nil, err
		}
	}
	if err := control.completedDebt(ctx); err != nil {
		return nil, err
	}
	return review, nil
}

func holdNativeRepairRecoveryCustody(ctx context.Context, execution nativeRepairExecution, positive bool, nft func(context.Context) (string, error)) (_ *nativeRepairRecoveryCustody, result error) {
	var manager *nativeUpdateInstallerCustody
	var archive *nativeRepairArchiveCustody
	var monitor *nativeUpdateMonitor
	closeCustody := func() error {
		var err error
		if monitor != nil {
			err = errors.Join(err, monitor.Close())
		}
		if archive != nil {
			err = errors.Join(err, archive.Close())
		}
		if manager != nil {
			err = errors.Join(err, manager.Close())
		}
		return err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, closeCustody())
		}
	}()
	var err error
	manager, err = holdNativeUpdateInstaller("/usr/bin/dpkg")
	if err != nil {
		return nil, err
	}
	if manager.expected != execution.NativeManager {
		return nil, errors.New("native repair recovery manager generation changed")
	}
	archive, err = holdNativeRepairArchive(ctx, execution.Source)
	if err != nil {
		return nil, err
	}
	tool, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, err
	}
	if err := attestNativeRepairTool(execution.Source.Origin.Artifact, tool); err != nil {
		return nil, err
	}
	if !positive && tool.Executable != execution.Source.Tool.Executable {
		return nil, errors.New("unattempted repair cancellation found changed original installed CLI")
	}
	monitor, err = holdNativeUpdateMonitor(ctx)
	if err != nil {
		return nil, err
	}
	inputs, err := nativeObservationInputsForRepair(&execution.Source)
	if err != nil {
		return nil, err
	}
	if err := monitor.holdExactNativeRepairCronWriter(inputs); err != nil {
		return nil, err
	}
	if err := monitor.watchNativePayloadRemovalAdmissionAt(ctx, inputs, false, "/"); err != nil {
		return nil, err
	}
	if err := monitor.watchNativePayloadServiceDefinitionsAt(ctx, inputs, execution.Source.Observation, false, "/"); err != nil {
		return nil, err
	}
	return &nativeRepairRecoveryCustody{
		observe: func(ctx context.Context) (nativeUpdateObservation, error) {
			return stableNativePayloadObservation(ctx, inputs, positive, nft)
		},
		registration: func(ctx context.Context) (nativeRepairRegistration, error) {
			return observeNativeRepairRegistration(ctx, execution.Source.PackageName, execution.Source.Origin.Artifact.Version)
		},
		revalidate: func(ctx context.Context) error {
			if err := archive.Revalidate(ctx); err != nil {
				return err
			}
			if err := manager.Validate(); err != nil {
				return err
			}
			if err := monitor.cron.Revalidate(false); err != nil {
				return err
			}
			return monitor.Revalidate(ctx)
		},
		preserve: monitor.Revalidate,
		close:    closeCustody,
	}, nil
}

func publishNativeRepairCancellation(ctx context.Context, directory *pinnedServiceDirectory, digest string, execution nativeRepairExecution, review nativeRepairRecovery) error {
	if ctx == nil || directory == nil || !validSHA256(digest) {
		return errors.New("native repair cancellation publication is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateNativeRepairExecution(execution); err != nil {
		return err
	}
	if err := nativeRepairRequireInventory(directory, []string{"execution-plan.json", "execution-approval.json", "recovery-approval.json"}); err != nil {
		return err
	}
	raw, err := readAPKTransitionBytes(directory, "execution-plan.json", 16<<20)
	expected, encodeErr := apkExecutionJSON(execution)
	if err != nil || encodeErr != nil || !bytes.Equal(raw, expected) || apkTransitionDigest(raw) != digest {
		return errors.New("native repair canceled proposal differs from authenticated execution")
	}
	var approval nativeRepairApproval
	approved, err := nativeUpdateRead(directory, "execution-approval.json", &approval)
	if err != nil || approval != (nativeRepairApproval{"syswarden-native-repair-approval/v1", digest, nativeRepairApprovalPurpose}) {
		return errors.New("native repair cancellation lacks the original distinct approval")
	}
	evidence := map[string]string{"execution-plan.json": digest, "execution-approval.json": apkTransitionDigest(approved)}
	if err := validateNativeRepairRecovery(review, digest, execution, "cancel-unattempted-approval", execution.Source.Observation, evidence); err != nil {
		return err
	}
	retained, err := readAPKTransitionBytes(directory, "recovery-approval.json", 16<<20)
	expected, encodeErr = apkExecutionJSON(review)
	if err != nil || encodeErr != nil || !bytes.Equal(retained, expected) {
		return errors.New("native repair cancellation lacks its exact separate recovery approval")
	}
	return nativeUpdateWrite(directory, "recovery-closed.json", nativeRepairCancelled{"syswarden-native-repair-cancelled/v1", digest, apkTransitionDigest(retained), true})
}
