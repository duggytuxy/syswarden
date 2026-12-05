//go:build linux

package system

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"reflect"
	"syscall"

	"syswarden-cli/config"

	"golang.org/x/sys/unix"
)

func nativeRepairTerminalRecords(phases []string) []string {
	names := []string{"execution-plan.json", "execution-approval.json", "armed.json", "native-started.json", "native-result.json", "native-output.log", "observed.json", "registration.json", "resources-closed.json"}
	for _, phase := range phases {
		names = append(names, "native-hook-"+phase+".json")
	}
	return names
}

// This inspects positive retained facts only. It never infers native completion
// from process absence, a partial journal, equal versions or a closed marker.
func inspectNativeRepairPositiveRecords(ctx context.Context, directory *pinnedServiceDirectory, digest string, execution nativeRepairExecution) (nativeRepairArmed, nativeRepairNativeResult, map[string]string, error) {
	var armed nativeRepairArmed
	var completed nativeRepairNativeResult
	evidence := map[string]string{}
	if ctx == nil || directory == nil || directory.root == nil || !validSHA256(digest) {
		return armed, completed, nil, errors.New("native repair positive inspection is incomplete")
	}
	read := func(name string, value any) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := nativeUpdateRead(directory, name, value)
		if err == nil {
			evidence[name] = apkTransitionDigest(raw)
		}
		return err
	}
	if err := read("armed.json", &armed); err != nil {
		return armed, completed, nil, err
	}
	if err := nativeRepairValidateAuthorizationRecords(directory, digest, execution, armed); err != nil {
		return armed, completed, nil, err
	}
	helper, err := nativeRepairHelperIdentity(directory, execution.Source.Tool.Executable.SHA256)
	if err != nil || helper != armed.Helper {
		return armed, completed, nil, errors.Join(errors.New("native repair positive helper custody differs"), err)
	}
	var started nativeRepairStarted
	if err := read("native-started.json", &started); err != nil {
		return armed, completed, nil, err
	}
	if started.Schema != "syswarden-native-repair-started/v1" || started.ExecutionSHA256 != digest || started.Native.PID <= 1 || started.Native.Start == 0 || started.Native.Executable != execution.NativeManager || started.Native.ParentPID != armed.Coordinator.PID {
		return armed, completed, nil, errors.New("native repair positive result lacks the original manager start")
	}
	var post *config.DEBRepairGenerationReceipt
	previous := evidence["armed.json"]
	for index, phase := range execution.phases() {
		var ack nativeRepairAcknowledgment
		name := "native-hook-" + phase + ".json"
		if err := read(name, &ack); err != nil {
			return armed, completed, nil, err
		}
		if ack.Schema != "syswarden-native-repair-acknowledgment/v1" || ack.ExecutionSHA256 != digest || ack.ArmedSHA256 != evidence["armed.json"] || ack.Sequence != index+1 || ack.Phase != phase || ack.PreviousSHA256 != previous || ack.Native != started.Native || ack.Helper.Executable != armed.Helper || ack.Helper.PID <= 1 || ack.Helper.PID == armed.Coordinator.PID || ack.Helper.ParentPID != started.Native.PID || ack.Helper.Start < started.Native.Start {
			return armed, completed, nil, errors.New("native repair positive result lacks the exact ordered native/helper acknowledgment chain")
		}
		if err := config.CheckDEBRepairPhaseReceipt(execution.Schema, phase, execution.Source.Origin.Artifact.Artifact.SHA256, ack.Receipt); err != nil {
			return armed, completed, nil, err
		}
		if phase == "post-install" {
			post = ack.Receipt
		}
		previous = evidence[name]
	}
	if err := read("native-result.json", &completed); err != nil {
		return armed, completed, nil, err
	}
	if !reflect.DeepEqual(post, completed.Receipt) || completed.Schema != "syswarden-native-repair-result/v1" || completed.ExecutionSHA256 != digest || completed.Native != started.Native || !completed.Completed || completed.ExitCode != 0 || completed.LastAckSHA256 != previous {
		return armed, completed, nil, errors.New("native repair requires positive original native completion; replay is refused")
	}
	output, err := readAPKTransitionBytes(directory, "native-output.log", 16<<20)
	if err != nil || len(output) == 0 || apkTransitionDigest(output) != completed.OutputSHA256 {
		return armed, completed, nil, errors.New("native repair original native diagnostics differ")
	}
	evidence["native-output.log"] = apkTransitionDigest(output)
	return armed, completed, evidence, ctx.Err()
}

// A random protected quarantine permits checking the actual renamed object
// before deletion. Any mismatch or interrupted retirement remains visible debt.
func retireNativeRepairResource(directory *pinnedServiceDirectory, name string, identity apkTransitionIdentity, dispatcher *apkTransitionHostEntry) error {
	info, err := directory.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if apkTransitionStat(info.Sys().(*syscall.Stat_t)) != identity {
		return errors.New("native repair resource identity changed before retirement")
	}
	if dispatcher != nil {
		current, err := readAPKNativeHookMode(directory.root, name, 0700)
		if err != nil || !reflect.DeepEqual(current, *dispatcher) {
			return errors.New("native repair dispatcher bytes changed before retirement")
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	retained := ".repair-retiring-" + hex.EncodeToString(nonce[:])
	if err := unix.Renameat2(directory.fd, name, directory.fd, retained, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := directory.sync(); err != nil {
		return err
	}
	current, err := directory.root.Lstat(retained)
	if err != nil {
		return err
	}
	actual := apkTransitionStat(current.Sys().(*syscall.Stat_t))
	// Rename can change only ctime; all original ownership and object facts stay.
	actual.ChangedSec, actual.ChangedNS = identity.ChangedSec, identity.ChangedNS
	if actual != identity {
		return errors.New("native repair quarantined resource is not the approved original object")
	}
	if dispatcher != nil {
		value, err := readAPKNativeHookMode(directory.root, retained, 0700)
		if err != nil || string(value.Content) != string(dispatcher.Content) || value.Absent || value.LinkTarget != "" {
			return errors.New("native repair quarantined dispatcher bytes differ")
		}
	}
	if err := directory.root.Remove(retained); err != nil {
		return err
	}
	if err := directory.sync(); err != nil {
		return err
	}
	if _, err := directory.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		return errors.New("native repair resource reappeared during retirement")
	}
	return nil
}

func closeNativeRepairResources(ctx context.Context, root, directory *pinnedServiceDirectory, digest string, execution nativeRepairExecution, armed nativeRepairArmed) error {
	actual, completed, _, err := inspectNativeRepairPositiveRecords(ctx, directory, digest, execution)
	if err != nil || !reflect.DeepEqual(actual, armed) {
		return errors.Join(errors.New("native repair resource closure lacks exact positive authority"), err)
	}
	if err := requireAPKCoordinatorAbsent(ctx, completed.Native.PID); err != nil {
		return err
	}
	if _, err := directory.root.Lstat("resources-closed.json"); err == nil {
		var previous nativeRepairResourcesClosed
		if _, err := nativeUpdateRead(directory, "resources-closed.json", &previous); err != nil {
			return err
		}
		if previous != (nativeRepairResourcesClosed{"syswarden-native-repair-resources-closed/v1", digest, true, true, true}) {
			return errors.New("native repair resource closure differs")
		}
		return nativeRepairResourcesAbsent(root, directory)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := retireNativeRepairResource(root, "active-hook", armed.Dispatcher.Identity, &armed.Dispatcher); err != nil {
		return err
	}
	if err := retireNativeRepairResource(directory, nativeRepairSocket, armed.Socket, nil); err != nil {
		return err
	}
	for _, entry := range []struct {
		directory *pinnedServiceDirectory
		name      string
	}{{root, "active-hook"}, {directory, nativeRepairSocket}} {
		if _, err := entry.directory.root.Lstat(entry.name); !errors.Is(err, os.ErrNotExist) {
			return errors.New("native repair resource absence is uncertain")
		}
	}
	record := nativeRepairResourcesClosed{"syswarden-native-repair-resources-closed/v1", digest, true, true, true}
	if _, err := directory.root.Lstat("resources-closed.json"); err == nil {
		var previous nativeRepairResourcesClosed
		if _, err := nativeUpdateRead(directory, "resources-closed.json", &previous); err != nil {
			return err
		}
		if previous != record {
			return errors.New("native repair resource closure changed")
		}
		return ctx.Err()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nativeUpdateWrite(directory, "resources-closed.json", record)
}

func publishNativeRepairClosure(ctx context.Context, directory *pinnedServiceDirectory, digest string, execution nativeRepairExecution) error {
	_, completed, _, err := inspectNativeRepairPositiveRecords(ctx, directory, digest, execution)
	if err != nil {
		return err
	}
	if err := requireAPKCoordinatorAbsent(ctx, completed.Native.PID); err != nil {
		return err
	}
	var observation nativeUpdateObservation
	if _, err := nativeUpdateRead(directory, "observed.json", &observation); err != nil {
		return err
	}
	if err := attestNativeRepairObservation(execution.Source.Observation, observation, execution.Source.Mode, true); err != nil {
		return err
	}
	var registration nativeRepairRegistration
	if _, err := nativeUpdateRead(directory, "registration.json", &registration); err != nil || registration != execution.Registration {
		return errors.New("native repair closure lacks unchanged selected fully installed registration")
	}
	var resources nativeRepairResourcesClosed
	if _, err := nativeUpdateRead(directory, "resources-closed.json", &resources); err != nil {
		return err
	}
	if resources != (nativeRepairResourcesClosed{"syswarden-native-repair-resources-closed/v1", digest, true, true, true}) {
		return errors.New("native repair closure retains effect-bearing resources")
	}
	phases := execution.phases()
	names := nativeRepairTerminalRecords(phases)
	if _, err := directory.root.Lstat("recovery-approval.json"); err == nil {
		var recovery nativeRepairRecovery
		if _, err := nativeUpdateRead(directory, "recovery-approval.json", &recovery); err != nil {
			return err
		}
		evidence := map[string]string{}
		for _, name := range nativeRepairRecoveryEvidenceNames("finalize-positive-result", phases) {
			raw, err := readAPKTransitionBytes(directory, name, 16<<20)
			if err != nil {
				return err
			}
			evidence[name] = apkTransitionDigest(raw)
		}
		if err := validateNativeRepairRecovery(recovery, digest, execution, "finalize-positive-result", observation, evidence); err != nil {
			return err
		}
		names = append(names, "recovery-approval.json")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if err := nativeRepairRequireInventory(directory, append(append([]string(nil), names...), nativeRepairHelper)); err != nil {
		return err
	}
	records := map[string]string{}
	for _, name := range names {
		raw, err := readAPKTransitionBytes(directory, name, 16<<20)
		if err != nil {
			return err
		}
		records[name] = apkTransitionDigest(raw)
	}
	if records["execution-plan.json"] != digest {
		return errors.New("native repair final execution digest changed")
	}
	return nativeUpdateWrite(directory, "terminal-closed.json", nativeRepairTerminalClosed{"syswarden-native-repair-closed/v1", nativeRepairOperation, digest, execution.Source.Mode, true, records})
}
