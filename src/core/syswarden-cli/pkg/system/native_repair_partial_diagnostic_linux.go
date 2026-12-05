//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"syscall"

	"syswarden-cli/config"
)

// A partial observation reports unresolved debt. It carries no approval or
// completion authority.
type nativeRepairPartialDiagnostic struct {
	ExecutionSHA256    string
	Registration       nativeRepairRegistration
	ArchiveSHA256      string
	PreRemoveSHA256    string
	FailedResultSHA256 string
	InstalledFiles     string
	CheckpointOrigin   string
}

func (d nativeRepairPartialDiagnostic) Error() string {
	history := fmt.Sprintf("native repair %s remains unresolved. %s %s %s is %s %s %s after its sole pre-remove acknowledgment %s. "+
		"The failed manager result is %s.",
		d.ExecutionSHA256, d.Registration.Name, d.Registration.Version, d.Registration.Architecture,
		d.Registration.Selection, d.Registration.Flag, d.Registration.State, d.PreRemoveSHA256, d.FailedResultSHA256)
	if d.InstalledFiles != "" {
		history += " " + d.InstalledFiles
	}
	history += fmt.Sprintf(" Preserve both journals and the signed archive %s.", d.ArchiveSHA256)
	if d.CheckpointOrigin != "" {
		return fmt.Sprintf("%s On an isolated copy of a verified pre-reinstall checkpoint, account for subsequent administrator and application changes. "+
			"If the checkpoint preserves them and the original active runtime, prepare a fresh review with 'syswarden repair native prepare --mode active --origin-update %s'. "+
			"Review the new proposal before approving its own execution digest", history, d.CheckpointOrigin)
	}
	return history + " If a verified pre-reinstall restore point exists, evaluate it on an isolated copy before returning the host to service"
}

var nativeRepairPartialNames = [...]string{
	"execution-plan.json", "execution-approval.json", nativeRepairHelper, nativeRepairSocket,
	"armed.json", "native-started.json", "native-hook-pre-remove.json", "native-result.json", "native-output.log",
}

type nativeRepairPartialSnapshot struct {
	report      nativeRepairPartialDiagnostic
	identities  [len(nativeRepairPartialNames)]apkTransitionIdentity
	preparation apkTransitionIdentity
}

func captureNativeRepairPartialNames(d *pinnedServiceDirectory) (identities [len(nativeRepairPartialNames)]apkTransitionIdentity, err error) {
	if err := nativeRepairRequireInventory(d, nativeRepairPartialNames[:]); err != nil {
		return identities, err
	}
	for i, name := range nativeRepairPartialNames {
		info, err := d.root.Lstat(name)
		if err != nil {
			return identities, err
		}
		identities[i] = apkTransitionStat(info.Sys().(*syscall.Stat_t))
	}
	return identities, nil
}

// The caller holds both protected roots and has already authenticated this
// execution, its preparation and its original positive update closure.
func inspectNativeRepairPartial(ctx context.Context, update, repairs, d, prep *pinnedServiceDirectory, digest string, execution nativeRepairExecution) (output nativeRepairPartialDiagnostic, result error) {
	var empty nativeRepairPartialDiagnostic
	defer func() {
		if result != nil {
			output = empty
		}
	}()
	archive, err := holdNativeRepairArchive(ctx, execution.Source)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, archive.Close()) }()
	manager, err := holdNativeUpdateInstaller("/usr/bin/dpkg")
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, manager.Close()) }()
	if manager.expected != execution.NativeManager {
		return empty, errors.New("partial repair manager differs from its authenticated generation")
	}

	observe := func() (nativeRepairPartialSnapshot, error) {
		var snapshot nativeRepairPartialSnapshot
		if err := errors.Join(ctx.Err(), manager.Validate(), attestRetainedDirectoryParent(nativeUpdateRoot, update, false),
			attestRetainedDirectoryParent(nativeRepairRoot, repairs, false), attestRetainedDirectoryParent(prep.file.Name(), prep, false),
			attestRetainedDirectoryParent(d.file.Name(), d, false)); err != nil {
			return snapshot, err
		}
		raw, err := nativeUpdateReadCommand(ctx, "/usr/bin/dpkg-query", "--show", nativeDEBRegistrationFormat, execution.Source.PackageName)
		if err != nil {
			return snapshot, err
		}
		registration, err := parseNativeDEBRegistration(raw, execution.Source.PackageName)
		if err != nil {
			return snapshot, err
		}
		snapshot.identities, err = captureNativeRepairPartialNames(d)
		if err != nil {
			return snapshot, err
		}
		info, err := prep.root.Lstat("plan.json")
		if err != nil {
			return snapshot, err
		}
		snapshot.preparation = apkTransitionStat(info.Sys().(*syscall.Stat_t))
		preparationRaw, err := readAPKTransitionBytes(prep, "plan.json", 16<<20)
		if err != nil || apkTransitionDigest(preparationRaw) != execution.PreparationSHA256 {
			return snapshot, errors.Join(errors.New("partial repair preparation changed"), err)
		}
		snapshot.report, err = readNativeRepairPartialWitness(ctx, update, d, digest, execution, nativeRepairRegistration(registration))
		if err != nil {
			return snapshot, err
		}
		current, err := captureNativeRepairPartialNames(d)
		if err != nil || current != snapshot.identities {
			return snapshot, errors.Join(errors.New("partial repair named generations changed"), err)
		}
		info, err = prep.root.Lstat("plan.json")
		if err != nil || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != snapshot.preparation {
			return snapshot, errors.Join(errors.New("partial repair named preparation changed"), err)
		}
		return snapshot, ctx.Err()
	}
	first, err := observe()
	if err != nil {
		return empty, err
	}
	installedBefore := observeNativeRepairPartialFiles(ctx, execution.Source, nativeUpdateReadCommand, captureNativeUpdatePayloadInputs)
	// Reauthenticate the original closed update and the retained DEB inside
	// this observation. Equal package names and versions are insufficient.
	if _, err := authenticateNativeRepairOriginWithRoot(ctx, update, execution.Source.Origin); err != nil {
		return empty, err
	}
	if err := errors.Join(archive.Revalidate(ctx), config.VerifyNativeRepairPartialOtherDebt(ctx, digest)); err != nil {
		return empty, err
	}
	installedAfter := observeNativeRepairPartialFiles(ctx, execution.Source, nativeUpdateReadCommand, captureNativeUpdatePayloadInputs)
	last, err := observe()
	if err != nil || first != last {
		return empty, errors.Join(errors.New("partial native repair evidence changed during inspection"), err)
	}
	// A divergent installation still has the same authenticated failed result.
	// Describe its files separately so the original diagnosis remains available.
	var matched bool
	last.report.InstalledFiles, matched = installedBefore.compare(installedAfter, execution.Source.Observation)
	if matched {
		last.report.CheckpointOrigin = execution.Source.Origin.UpdateExecutionSHA256
	}
	return last.report, ctx.Err()
}

type nativeRepairPartialFiles struct {
	fileList, payload, scripts, metadata string
	problem                              string
}

func observeNativeRepairPartialFiles(ctx context.Context, source nativeRepairSource,
	read func(context.Context, string, ...string) ([]byte, error),
	capture func(context.Context, *nativePayloadObservationInputs, bool) (string, string, string, error),
) nativeRepairPartialFiles {
	inputs, err := nativeObservationInputsForRepair(&source)
	if err != nil {
		return nativeRepairPartialFiles{problem: err.Error()}
	}
	listed, err := read(ctx, "/usr/bin/dpkg-query", "--admindir=/var/lib/dpkg", "--listfiles", source.PackageName)
	if err != nil {
		return nativeRepairPartialFiles{problem: err.Error()}
	}
	result := nativeRepairPartialFiles{fileList: apkTransitionDigest(listed)}
	if err := validateNativeRepairInstalledPaths(listed, inputs.Source.Archive); err != nil {
		result.problem = err.Error()
		return result
	}
	result.payload, result.scripts, result.metadata, err = capture(ctx, inputs, false)
	if err != nil {
		result.problem = err.Error()
	}
	return result
}

func (before nativeRepairPartialFiles) compare(after nativeRepairPartialFiles, original nativeUpdateObservation) (string, bool) {
	if before != after {
		return "The installed-file observations changed during inspection. Recheck the installed files and dpkg scripts.", false
	}
	if after.problem != "" {
		return fmt.Sprintf("The installed-file check could not establish the original file inventory (%s).", after.problem), false
	}
	var different []string
	for _, field := range []struct{ name, current, expected string }{
		{"payload generations", after.payload, original.SourcePayloadSHA256},
		{"maintainer script contents", after.scripts, original.NativeScriptsSHA256},
		{"payload ancestry and attributes", after.metadata, original.PayloadMetadataSHA256},
	} {
		if !validSHA256(field.current) || field.current != field.expected {
			different = append(different, field.name)
		}
	}
	if len(different) != 0 {
		return fmt.Sprintf("The current %s differ from the original repair evidence.", strings.Join(different, ", ")), false
	}
	return "Both observations matched the registered file list to the signed archive and confirmed the original payload generations, ancestry, attributes and maintainer script contents.", true
}

type nativeRepairPartialWitness struct {
	armed      nativeRepairArmed
	armedRaw   []byte
	started    nativeRepairStarted
	startedRaw []byte
	ack        nativeRepairAcknowledgment
	ackRaw     []byte
	failure    nativeRepairNativeResult
	failureRaw []byte
	output     []byte
}

func readNativeRepairPartialWitness(ctx context.Context, update, d *pinnedServiceDirectory, digest string, execution nativeRepairExecution, registration nativeRepairRegistration) (nativeRepairPartialDiagnostic, error) {
	var empty nativeRepairPartialDiagnostic
	var witness nativeRepairPartialWitness
	for _, record := range []struct {
		name  string
		value any
		raw   *[]byte
	}{
		{"armed.json", &witness.armed, &witness.armedRaw},
		{"native-started.json", &witness.started, &witness.startedRaw},
		{"native-hook-pre-remove.json", &witness.ack, &witness.ackRaw},
		{"native-result.json", &witness.failure, &witness.failureRaw},
	} {
		raw, err := nativeUpdateRead(d, record.name, record.value)
		if err != nil {
			return empty, err
		}
		*record.raw = raw
	}
	var err error
	witness.output, err = readAPKTransitionBytes(d, "native-output.log", 16<<20)
	if err != nil {
		return empty, err
	}
	if err := nativeRepairValidateAuthorizationRecords(d, digest, execution, witness.armed); err != nil {
		return empty, err
	}
	diagnostic, err := classifyNativeRepairPartial(digest, execution, registration, witness)
	if err != nil {
		return empty, err
	}
	helper, err := nativeRepairHelperIdentity(d, execution.Source.Tool.Executable.SHA256)
	if err != nil || helper != witness.armed.Helper {
		return empty, errors.Join(errors.New("partial native repair helper changed"), err)
	}
	socket, err := d.root.Lstat(nativeRepairSocket)
	if err != nil || socket.Mode().Type() != os.ModeSocket || apkTransitionStat(socket.Sys().(*syscall.Stat_t)) != witness.armed.Socket {
		return empty, errors.New("partial native repair socket differs from the original")
	}
	gate, err := readAPKNativeHookMode(update.root, "active-hook", 0700)
	if err != nil || !reflect.DeepEqual(gate, witness.armed.Dispatcher) {
		return empty, errors.New("partial native repair dispatcher differs from the original")
	}
	for _, pid := range []int{witness.armed.Coordinator.PID, witness.started.Native.PID, witness.ack.Helper.PID} {
		if err := requireAPKCoordinatorAbsent(ctx, pid); err != nil {
			return empty, err
		}
	}
	return diagnostic, ctx.Err()
}

func classifyNativeRepairPartial(digest string, execution nativeRepairExecution, registration nativeRepairRegistration, w nativeRepairPartialWitness) (nativeRepairPartialDiagnostic, error) {
	var empty nativeRepairPartialDiagnostic
	raw, err := apkExecutionJSON(execution)
	if err != nil || !validSHA256(digest) || apkTransitionDigest(raw) != digest || validateNativeRepairExecution(execution) != nil || execution.Source.Mode != "active" {
		return empty, errors.New("partial repair lacks the original validated execution")
	}
	want := execution.Registration
	want.Flag, want.State = "reinstreq", "half-configured"
	if registration != want {
		return empty, errors.New("partial repair requires the same selected half-configured DEB")
	}
	// Compare the canonical bytes as well as the links. A decoder accepting
	// trailing fields or alternate encoding must not create a new digest.
	for _, record := range []struct {
		value any
		raw   []byte
	}{{w.armed, w.armedRaw}, {w.started, w.startedRaw}, {w.ack, w.ackRaw}, {w.failure, w.failureRaw}} {
		canonical, err := apkExecutionJSON(record.value)
		if err != nil || !bytes.Equal(canonical, record.raw) {
			return empty, errors.New("partial native repair contains a noncanonical record")
		}
	}
	native := w.started.Native
	if w.armed.Schema != nativeRepairHandoffSchema || w.armed.ExecutionSHA256 != digest || w.armed.Coordinator.PID <= 1 ||
		w.started.Schema != "syswarden-native-repair-started/v1" || w.started.ExecutionSHA256 != digest || native.PID <= 1 ||
		native.PID == w.armed.Coordinator.PID || native.ParentPID != w.armed.Coordinator.PID || native.Start < w.armed.Coordinator.Start ||
		native.Start == 0 || native.Executable != execution.NativeManager {
		return empty, errors.New("partial native repair lacks its original manager lineage")
	}
	armedSHA, ackSHA := apkTransitionDigest(w.armedRaw), apkTransitionDigest(w.ackRaw)
	if w.ack.Schema != "syswarden-native-repair-acknowledgment/v1" || w.ack.ExecutionSHA256 != digest || w.ack.Sequence != 1 || w.ack.Receipt != nil ||
		w.ack.Phase != "pre-remove" || w.ack.ArmedSHA256 != armedSHA || w.ack.PreviousSHA256 != armedSHA ||
		w.ack.Native != native || w.ack.Helper.PID <= 1 || w.ack.Helper.PID == native.PID || w.ack.Helper.PID == w.armed.Coordinator.PID ||
		w.ack.Helper.ParentPID != native.PID || w.ack.Helper.Start < native.Start || w.ack.Helper.Executable != w.armed.Helper {
		return empty, errors.New("partial repair lacks the one witnessed original pre-remove callback")
	}
	outputSHA := apkTransitionDigest(w.output)
	if w.failure.Schema != "syswarden-native-repair-result/v1" || w.failure.ExecutionSHA256 != digest || w.failure.Native != native ||
		w.failure.Receipt != nil || w.failure.Completed || w.failure.ExitCode != -1 || w.failure.LastAckSHA256 != ackSHA || len(w.output) == 0 || w.failure.OutputSHA256 != outputSHA {
		return empty, errors.New("partial native repair lacks the recorded failed manager result")
	}
	return nativeRepairPartialDiagnostic{ExecutionSHA256: digest, Registration: registration, ArchiveSHA256: execution.Source.Origin.Artifact.Artifact.SHA256,
		PreRemoveSHA256: ackSHA, FailedResultSHA256: apkTransitionDigest(w.failureRaw)}, nil
}
