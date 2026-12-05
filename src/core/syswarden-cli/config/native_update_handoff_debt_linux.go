//go:build linux

package config

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"syscall"
)

func nativeDebtUpdatePhases(plan nativeDebtExecution) ([]string, error) {
	if plan.SourceExecutableFence != "" && plan.SourceExecutableFence != nativeDebtHistoricalFence {
		return nil, errors.New("native historical execution fence is unknown")
	}
	switch plan.SourceContract {
	case "source-and-candidate-bound-native-preservation-deb-post-invoke-v1":
		if plan.Format == "deb" && plan.SourceExecutableFence == "" && len(plan.RPMContract) == 0 {
			return []string{"pre-remove", "pre-install", "post-install"}, nil
		}
	case "source-and-candidate-bound-native-preservation-v1":
		if plan.Format == "deb" {
			return []string{"pre-remove", "pre-install", "post-remove", "post-install"}, nil
		}
		if plan.Format == "rpm" {
			return []string{"pre-install", "post-install", "pre-remove", "post-remove"}, nil
		}
	case "historical-4.10.4-deb-noop-upgrade-v1":
		if plan.Format == "deb" {
			return []string{"pre-install", "post-install"}, nil
		}
	case "historical-4.10.4-rpm-manager-refresh-v1":
		if plan.Format == "rpm" {
			return []string{"pre-install", "post-install"}, nil
		}
	}
	return nil, errors.New("native update source, format and execution contract disagree")
}

func nativeDebtUpdateExecutable(file nativeDebtRuntimeFile) bool {
	id := file.Identity
	return nativeDebtHex(file.SHA256) && id.Inode != 0 && id.Mode&syscall.S_IFMT == syscall.S_IFREG && id.Mode&0022 == 0 && id.UID == 0 && id.GID == 0 && id.Size > 0 && id.Size <= 64<<20
}

type nativeDebtUpdateResult struct {
	Schema          string                 `json:"schema"`
	ExecutionSHA256 string                 `json:"execution_sha256"`
	Native          nativeDebtFenceProcess `json:"native"`
	ExitCode        int                    `json:"exit_code"`
	Completed       bool                   `json:"completed"`
	OutputSHA256    string                 `json:"output_sha256"`
}

func nativeDebtUpdateGate(digest string) []byte {
	return []byte("#!/bin/sh\nset -eu\n[ \"$#\" -eq 1 ] || exit 1\ncase \"$1\" in pre-install|post-install|pre-remove|post-remove) ;; *) exit 1 ;; esac\nexec " + nativeUpdateDebtRoot + "/execution-" + digest + "/candidate-helper internal-native-update-hook --execution-plan " + digest + " --phase \"$1\"\n")
}

// The update protocol binds each hook to the armed handoff and manager. Its v1
// records have no predecessor digest. The serialized phase names, original
// helper processes and nondecreasing kernel start ticks can be checked offline.
func verifyNativeDebtHandoff(root *os.Root, digest string, plan nativeDebtExecution, records map[string]string, phases []string, uid, gid uint32) error {
	return verifyNativeDebtHandoffHelper(root, digest, plan, records, phases, uid, gid, nil, plan.CandidateCLISHA256)
}

func verifyNativeDebtHandoffHelper(root *os.Root, digest string, plan nativeDebtExecution, records map[string]string, phases []string, uid, gid uint32, volume *rpmDebtHelperVolume, coordinatorSHA256 string) error {
	read := func(name string, value any) error {
		raw, err := nativeDebtRead(root, name, uid, gid)
		if err != nil || nativeDebtDigest(raw) != records[name] {
			return errors.Join(errors.New("native handoff record differs from the closed execution"), err)
		}
		return nativeDebtJSON(raw, value)
	}
	var approval nativeRepairDebtApproval
	if err := read("execution-approval.json", &approval); err != nil {
		return err
	}
	if approval != (nativeRepairDebtApproval{"syswarden-native-update-approval/v1", digest, "explicit-native-payload-execution"}) {
		return errors.New("native update lacks its explicit execution approval")
	}
	const schema = "syswarden-native-update-handoff/v1"
	var armed nativeRepairDebtArmed
	if err := read("armed.json", &armed); err != nil {
		return err
	}
	if armed.Schema != schema || armed.ExecutionSHA256 != digest || armed.ApprovalSHA256 != records["execution-approval.json"] || armed.Coordinator.PID <= 1 || armed.Coordinator.ParentPID <= 0 || armed.Coordinator.ParentPID == armed.Coordinator.PID || armed.Coordinator.Start == 0 || !nativeDebtUpdateExecutable(armed.Coordinator.Executable) || armed.Helper.SHA256 != plan.CandidateCLISHA256 || !nativeRepairDebtFile(armed.Helper, 0700, 1) {
		return errors.New("native update armed evidence differs from its approved execution")
	}
	if (plan.SourceExecutableFence != "" || volume != nil) && armed.Coordinator.Executable.SHA256 != coordinatorSHA256 {
		return errors.New("native update coordinator differs from its approved executable")
	}
	gate := nativeDebtUpdateGate(digest)
	dispatcher := armed.Dispatcher
	if dispatcher.Path != "active-hook" || dispatcher.Absent || dispatcher.LinkTarget != "" || !bytes.Equal(dispatcher.Content, gate) || dispatcher.Identity.Inode == 0 || dispatcher.Identity.Mode != syscall.S_IFREG|0700 || dispatcher.Identity.Links != 1 || dispatcher.Identity.Size != int64(len(gate)) || dispatcher.Identity.UID != 0 || dispatcher.Identity.GID != 0 || armed.Socket.Mode != syscall.S_IFSOCK|0600 || armed.Socket.Inode == 0 || armed.Socket.Links != 1 || armed.Socket.UID != 0 || armed.Socket.GID != 0 {
		return errors.New("native update armed dispatcher or transport differs")
	}
	if err := nativeDebtRetainedHelperVolume(root, "candidate-helper", armed.Helper, uid, gid, volume); err != nil {
		return err
	}
	if _, err := root.Lstat("native-handoff.sock"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("native update closure retains an active or ambiguous transport")
	}
	var started nativeRepairDebtStarted
	if err := read("native-started.json", &started); err != nil {
		return err
	}
	native := started.Native
	id := native.Executable.Identity
	if started.Schema != "syswarden-native-update-started/v1" || started.ExecutionSHA256 != digest || native.PID <= 1 || native.PID == armed.Coordinator.PID || native.ParentPID != armed.Coordinator.PID || native.Start < armed.Coordinator.Start || !nativeDebtUpdateExecutable(native.Executable) || id.Mode&0111 == 0 || id.Links != 1 {
		return errors.New("native update start lacks the original protected manager")
	}
	var result nativeDebtUpdateResult
	if err := read("native-result.json", &result); err != nil {
		return err
	}
	if result.Schema != "syswarden-native-update-result/v1" || result.ExecutionSHA256 != digest || !result.Completed || result.ExitCode != 0 || result.Native != native {
		return errors.New("native update result does not close its original manager")
	}
	output, err := nativeDebtRead(root, "native-output.log", uid, gid)
	if err != nil || nativeDebtDigest(output) != result.OutputSHA256 {
		return errors.Join(errors.New("native update diagnostics differ from the original manager result"), err)
	}
	for _, phase := range []string{"pre-remove", "pre-install", "post-remove", "post-install"} {
		if !slices.Contains(phases, phase) {
			if _, err := root.Lstat("native-hook-" + phase + ".json"); !errors.Is(err, os.ErrNotExist) {
				return errors.New("native update retains an undeclared callback")
			}
		}
	}
	lastStart := native.Start
	type processGeneration struct {
		pid   int
		start uint64
	}
	seen := make(map[processGeneration]bool, len(phases))
	for _, phase := range phases {
		var ack apkDebtNativeHookAcknowledgment
		if err := read("native-hook-"+phase+".json", &ack); err != nil {
			return err
		}
		request := apkDebtNativeHookPacket{schema, digest, records["armed.json"], phase, "request"}
		helper := ack.Helper
		if ack.DatabaseSHA256 != "" || ack.Request != request || ack.Native != native || helper.Executable != armed.Helper || helper.PID <= 1 || helper.PID == native.PID || helper.PID == armed.Coordinator.PID || helper.ParentPID <= 1 || helper.ParentPID == helper.PID || helper.ParentPID == armed.Coordinator.PID || helper.Start < lastStart {
			return errors.New("native update phase lacks its bound request, manager or original helper")
		}
		generation := processGeneration{helper.PID, helper.Start}
		if seen[generation] {
			return errors.New("native update reused a helper process across phases")
		}
		seen[generation] = true
		lastStart = helper.Start
	}
	return nil
}
