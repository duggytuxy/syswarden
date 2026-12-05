//go:build linux

package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const nativeRepairDebtOperation = "exact-reinstall"
const nativeRepairDebtPurpose = "explicit-exact-reinstall-preserving-existing-policy"

func nativeRepairDebtPhases(postInvoke bool) []string {
	if postInvoke {
		return []string{"pre-remove", "pre-install", "post-install"}
	}
	return []string{"pre-remove", "pre-install", "post-remove", "post-install"}
}

func nativeRepairDebtRecords(phases []string) []string {
	result := []string{"execution-plan.json", "execution-approval.json", "armed.json", "native-started.json", "native-result.json", "native-output.log", "observed.json", "registration.json", "resources-closed.json"}
	for _, phase := range phases {
		result = append(result, "native-hook-"+phase+".json")
	}
	return result
}

func nativeRepairDebtFile(value nativeDebtRuntimeFile, mode uint32, links uint64) bool {
	id := value.Identity
	return nativeDebtHex(value.SHA256) && id.Inode != 0 && id.Mode == syscall.S_IFREG|mode && id.UID == 0 && id.GID == 0 && id.Links == links && id.Size > 0 && id.Size <= 64<<20 && id.ModifiedNS >= 0 && id.ModifiedNS < 1e9 && id.ChangedNS >= 0 && id.ChangedNS < 1e9
}

func nativeRepairDebtProcess(value nativeDebtFenceProcess, mode uint32, links uint64) bool {
	return value.PID > 1 && value.ParentPID > 0 && value.PID != value.ParentPID && value.Start != 0 && nativeRepairDebtFile(value.Executable, mode, links)
}

func nativeRepairDebtVersionNumbers(value string) ([3]int64, bool) {
	var numbers [3]int64
	if len(value) < 7 || len(value) > 35 || value[0] != 'v' {
		return numbers, false
	}
	parts := strings.Split(value[1:], ".")
	if len(parts) != 3 || parts[0] == "" || len(parts[1]) != 2 || parts[2] == "" || len(parts[0]) > 1 && parts[0][0] == '0' || len(parts[2]) > 1 && parts[2][0] == '0' {
		return numbers, false
	}
	for i, part := range parts {
		for _, digit := range part {
			if digit < '0' || digit > '9' {
				return numbers, false
			}
		}
		number, err := strconv.ParseInt(part, 10, 31)
		if err != nil {
			return numbers, false
		}
		numbers[i] = number
	}
	return numbers, true
}

func validateNativeRepairDebtExecution(plan nativeRepairDebtExecution) error {
	source := plan.Source
	origin := source.Origin
	artifact := origin.Artifact
	item := artifact.Artifact
	if source.Schema != "syswarden-native-repair-source/v1" && (source.Schema != nativeRepairDebtSourceV2 || source.PackageName != "syswarden") {
		return errors.New("native repair debt has an unsupported source representation")
	}
	if !ValidDEBRepairExecutionSchema(plan.Schema, source.DEBRemovalPolicy) || plan.Operation != nativeRepairDebtOperation || !nativeDebtHex(plan.PreparationSHA256) || !plan.ActivationAuthorityUnchanged || source.Operation != nativeRepairDebtOperation || (source.Mode != "active" && source.Mode != "inactive") || (source.PackageName != "syswarden" && source.PackageName != "syswarden-base") || source.Format != "deb" || origin.Schema != "syswarden-native-repair-update-origin/v1" {
		return errors.New("native repair debt has a foreign operation or source contract")
	}
	for _, digest := range []string{origin.UpdateExecutionSHA256, origin.UpdatePreparationSHA256, origin.TerminalClosureSHA256, artifact.ManifestSHA256, artifact.SignatureSHA256, item.SHA256, artifact.Archive.MetadataSHA256, artifact.Archive.DependenciesSHA256} {
		if !nativeDebtHex(digest) {
			return errors.New("native repair debt has incomplete authenticated origin bindings")
		}
	}
	_, validVersion := nativeRepairDebtVersionNumbers(artifact.Version)
	if !validVersion || item.PackageName != source.PackageName || item.OS != "linux" || item.Architecture != "amd64" || item.Format != "deb" || item.Filename != source.PackageName+"_"+strings.TrimPrefix(artifact.Version, "v")+"_amd64.deb" || item.Size <= 0 || item.Size > 1<<30 {
		return errors.New("native repair debt artifact identity is unsupported")
	}
	registration := nativeRepairDebtRegistration{source.PackageName, "install", "ok", "installed", strings.TrimPrefix(artifact.Version, "v"), "amd64"}
	if plan.Registration != registration || !nativeRepairDebtFile(plan.NativeManager, 0755, 1) || !nativeRepairDebtProcess(source.Tool, 0750, 1) {
		return errors.New("native repair debt lacks exact registration, manager or original tool")
	}
	cli, core := "", ""
	var policy nativeRepairDebtMember
	previous := ""
	if len(artifact.Archive.Members) < 2 || len(artifact.Archive.Members) > 96 {
		return errors.New("native repair debt lacks its bounded original payload inventory")
	}
	for _, member := range artifact.Archive.Members {
		if member.Path <= previous || path.Clean(member.Path) != member.Path || strings.HasPrefix(member.Path, "/") || member.Path == ".." || strings.HasPrefix(member.Path, "../") || strings.ContainsAny(member.Path, "\x00\r\n\t") || !nativeDebtHex(member.SHA256) {
			return errors.New("native repair debt payload inventory is ambiguous")
		}
		previous = member.Path
		if member.Path == "etc/dpkg/dpkg.cfg.d/70-syswarden-removal-admission" {
			policy = member
		}
		if member.Path == "opt/syswarden/bin/syswarden-cli" || member.Path == "opt/syswarden/bin/syswarden-core" {
			if member.Kind != "file" || member.Mode != 0750 || member.Size <= 0 || member.Size > 64<<20 || member.Target != "" {
				return errors.New("native repair debt executable inventory is invalid")
			}
			if member.Path == "opt/syswarden/bin/syswarden-cli" {
				cli = member.SHA256
				if member.Size != source.Tool.Executable.Identity.Size {
					return errors.New("native repair debt tool length differs from original archive")
				}
			} else {
				core = member.SHA256
			}
		}
	}
	if cli == "" || core == "" || source.Tool.Executable.SHA256 != cli {
		return errors.New("native repair debt tool is not the original authenticated image")
	}
	names := []string{"postinst", "postrm", "preinst", "prerm"}
	if wire := source.DEBRemovalPolicy; wire != "" {
		// Pin the canonical policy with its single CLI digest placeholder restored.
		// Also bind the actual bytes to the member of the original closed archive.
		const templateSHA256 = "b167f3860335545ac8f91cdb19499d9803e210540c30a4b7c3081cb7c4742e2e"
		if !strings.HasPrefix(artifact.Version, "v5.") || len(wire) > 2048 || strings.Count(wire, cli) != 1 || nativeDebtDigest([]byte(strings.Replace(wire, cli, "@CLI_SHA256@", 1))) != templateSHA256 || policy.Kind != "file" || policy.Mode != 0644 || policy.Target != "" || policy.Size != int64(len(wire)) || policy.SHA256 != nativeDebtDigest([]byte(wire)) {
			return errors.New("native repair debt post-invoke policy differs from the original CLI and archive")
		}
		names = []string{"postinst", "preinst", "prerm"}
	} else if policy.Path != "" {
		// The historical pre-invoke configuration is exactly 188 bytes including its newline.
		const legacyPolicySHA256 = "aae3d5b444b7d53d3fa40a028f37a69bf401c353fe6b906afd6598571c43a1c4"
		if policy.Kind != "file" || policy.Mode != 0644 || policy.Size != 188 || policy.Target != "" || policy.SHA256 != legacyPolicySHA256 {
			return errors.New("native repair debt lacks the original Debian admission policy")
		}
	}
	if len(artifact.Archive.Scripts) != len(names) {
		return errors.New("native repair debt lacks the exact original lifecycle script inventory")
	}
	for index, name := range names {
		script := artifact.Archive.Scripts[index]
		if script.Name != name || script.Size <= 0 || script.Size > 1<<20 || !nativeDebtHex(script.SHA256) {
			return errors.New("native repair debt script inventory is incomplete or unordered")
		}
	}
	if err := attestNativeRepairDebtObservation(source.Observation, source.Observation, source.Mode, false); err != nil {
		return err
	}
	if source.Mode == "active" && source.Observation.Core.Executable.SHA256 != core {
		return errors.New("native repair debt running core is not the original authenticated image")
	}
	return nil
}

func attestNativeRepairDebtObservation(original, current nativeRepairDebtObservation, mode string, after bool) error {
	for _, pair := range [][2]string{{original.HostSHA256, current.HostSHA256}, {original.AdministratorSHA256, current.AdministratorSHA256}, {original.PackagesSHA256, current.PackagesSHA256}, {original.ReasonsSHA256, current.ReasonsSHA256}, {original.PayloadMetadataSHA256, current.PayloadMetadataSHA256}, {original.NativeScriptsSHA256, current.NativeScriptsSHA256}} {
		if !nativeDebtHex(pair[0]) || pair[0] != pair[1] {
			return errors.New("native repair debt changed original protection, configuration, registrations, reasons or scripts")
		}
	}
	if !nativeDebtHex(original.SourcePayloadSHA256) || !nativeDebtHex(current.SourcePayloadSHA256) || !after && original.SourcePayloadSHA256 != current.SourcePayloadSHA256 || original.BuildIDUnrelatedSHA256 != "" || current.BuildIDUnrelatedSHA256 != "" || len(original.ServiceReloadPending) != 0 || !reflect.DeepEqual(original.ServiceDefinitions, current.ServiceDefinitions) {
		return errors.New("native repair debt payload or service evidence differs")
	}
	previous := ""
	for _, unit := range current.ServiceReloadPending {
		if !after || unit <= previous || unit != "syswarden-core.service" && unit != "syswarden-firewall.service" {
			return errors.New("native repair debt has foreign service reload debt")
		}
		approved := false
		for _, definition := range original.ServiceDefinitions {
			if definition.Unit == unit {
				for _, part := range definition.Parts {
					expected := map[string]string{"syswarden-core.service": "/usr/lib/systemd/system/syswarden-core.service.d/10-syswarden-socket-ownership.conf", "syswarden-firewall.service": "/usr/lib/systemd/system/syswarden-firewall.service.d/10-syswarden-wireguard-ordering.conf"}[unit]
					approved = approved || part.PackageReplacement && part.Path == expected && nativeDebtHex(part.SHA256)
				}
			}
		}
		if !approved {
			return errors.New("native repair debt reload lacks an exact package definition replacement")
		}
		previous = unit
	}
	if mode == "inactive" {
		if original.Core != nil || current.Core != nil {
			return errors.New("inactive native repair debt acquired a running core")
		}
		return nil
	}
	if mode != "active" || original.Core == nil || current.Core == nil || !nativeRepairDebtProcess(*original.Core, 0750, 1) {
		return errors.New("active native repair debt lacks its original core")
	}
	now := *current.Core
	if after && now != *original.Core {
		if !nativeRepairDebtProcess(now, 0750, 0) {
			return errors.New("native repair debt core lacks its exact native unlink transition")
		}
		now.Executable.Identity.Links = original.Core.Executable.Identity.Links
		now.Executable.Identity.ChangedSec = original.Core.Executable.Identity.ChangedSec
		now.Executable.Identity.ChangedNS = original.Core.Executable.Identity.ChangedNS
	}
	if now != *original.Core {
		return errors.New("native repair debt lost the original running core")
	}
	return nil
}

func nativeRepairDebtGate(digest string) []byte {
	return []byte("#!/bin/sh\nset -eu\n[ \"$#\" -eq 1 ] || exit 1\ncase \"$1\" in pre-install|post-install|pre-remove|post-remove) ;; *) exit 1 ;; esac\nexec /var/backups/syswarden-native-repairs-v1/execution-" + digest + "/repair-helper internal-native-repair-hook --execution-plan " + digest + " --phase \"$1\"\n")
}

// This function checks retained terminal semantics, not current host state or
// signature trust. Apply/recovery must separately prove origin and live custody.
func inspectNativeRepairPositiveDebtRecords(ctx context.Context, root *os.Root, digest string, uid, gid uint32) error {
	if ctx == nil || root == nil || !nativeDebtHex(digest) {
		return errors.New("native repair terminal inspection is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	before, err := root.Stat(".")
	if err != nil {
		return err
	}
	status, ok := before.Sys().(*syscall.Stat_t)
	namedBefore, namedErr := os.Lstat(root.Name())
	if !ok || !path.IsAbs(root.Name()) || path.Clean(root.Name()) != root.Name() || before.Mode() != os.ModeDir|0700 || status.Uid != uid || status.Gid != gid || namedErr != nil || !nativeDebtSameStat(before, namedBefore) {
		return errors.New("native repair terminal directory is unprotected or replaced")
	}
	read := func(name string, value any) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, err := nativeDebtRead(root, name, uid, gid)
		if err == nil && value != nil {
			err = nativeDebtJSON(raw, value)
		}
		return raw, err
	}
	var plan nativeRepairDebtExecution
	raw, err := read("execution-plan.json", &plan)
	if err != nil || nativeDebtDigest(raw) != digest {
		return errors.Join(errors.New("native repair execution identity differs"), err)
	}
	if err := validateNativeRepairDebtExecution(plan); err != nil {
		return err
	}
	var closed nativeRepairDebtClosure
	closedRaw, err := read("terminal-closed.json", &closed)
	if err != nil || closed.Schema != "syswarden-native-repair-closed/v1" || closed.Operation != nativeRepairDebtOperation || closed.ExecutionSHA256 != digest || closed.Mode != plan.Source.Mode || !closed.ActivationAuthorityUnchanged {
		return errors.Join(errors.New("native repair lacks its exact positive terminal closure"), err)
	}
	phases := nativeRepairDebtPhases(plan.Source.DEBRemovalPolicy != "")
	required := nativeRepairDebtRecords(phases)
	if _, exists := closed.Records["recovery-approval.json"]; exists {
		required = append(required, "recovery-approval.json")
	}
	if len(required) != len(closed.Records) || closed.Records["execution-plan.json"] != digest {
		return errors.New("native repair terminal record set is incomplete or foreign")
	}
	captured := map[string][]byte{"terminal-closed.json": closedRaw}
	for _, name := range required {
		raw, err := read(name, nil)
		if err != nil || !nativeDebtHex(closed.Records[name]) || nativeDebtDigest(raw) != closed.Records[name] {
			return fmt.Errorf("native repair terminal witness %s differs", name)
		}
		captured[name] = raw
	}
	decode := func(name string, value any) error { return nativeDebtJSON(captured[name], value) }
	var approval nativeRepairDebtApproval
	if err := decode("execution-approval.json", &approval); err != nil {
		return err
	}
	if approval != (nativeRepairDebtApproval{"syswarden-native-repair-approval/v1", digest, nativeRepairDebtPurpose}) {
		return errors.New("native repair has no separate exact execution approval")
	}
	var armed struct {
		nativeRepairDebtArmed
		ArchiveDescriptor int `json:"archive_descriptor,omitempty"`
	}
	if err := decode("armed.json", &armed); err != nil {
		return err
	}
	if plan.Schema == DEBRepairReceiptExecutionSchema {
		if armed.ArchiveDescriptor < 3 || armed.ArchiveDescriptor > 1<<31-1 {
			return errors.New("native repair receipt lacks the original archive descriptor")
		}
	} else if armed.ArchiveDescriptor != 0 {
		return errors.New("legacy native repair contains an archive descriptor")
	}
	if armed.Schema != "syswarden-native-repair-handoff/v1" || armed.ExecutionSHA256 != digest || armed.ApprovalSHA256 != closed.Records["execution-approval.json"] || !nativeRepairDebtProcess(armed.Coordinator, 0750, 1) || armed.Coordinator.Executable != plan.Source.Tool.Executable || !nativeRepairDebtFile(armed.Helper, 0700, 1) || armed.Helper.SHA256 != plan.Source.Tool.Executable.SHA256 || armed.Helper.Identity.Size != plan.Source.Tool.Executable.Identity.Size {
		return errors.New("native repair armed authority differs from its exact review")
	}
	gate := nativeRepairDebtGate(digest)
	if armed.Dispatcher.Path != "active-hook" || armed.Dispatcher.Absent || armed.Dispatcher.LinkTarget != "" || !bytes.Equal(armed.Dispatcher.Content, gate) || armed.Dispatcher.Identity.Mode != syscall.S_IFREG|0700 || armed.Dispatcher.Identity.UID != 0 || armed.Dispatcher.Identity.GID != 0 || armed.Dispatcher.Identity.Links != 1 || armed.Dispatcher.Identity.Inode == 0 || armed.Dispatcher.Identity.Size != int64(len(gate)) || armed.Socket.Mode != syscall.S_IFSOCK|0600 || armed.Socket.UID != 0 || armed.Socket.GID != 0 || armed.Socket.Inode == 0 {
		return errors.New("native repair dispatcher or transport custody is foreign")
	}
	var started nativeRepairDebtStarted
	if err := decode("native-started.json", &started); err != nil {
		return err
	}
	if started.Schema != "syswarden-native-repair-started/v1" || started.ExecutionSHA256 != digest || !nativeRepairDebtProcess(started.Native, 0755, 1) || started.Native.Executable != plan.NativeManager || started.Native.ParentPID != armed.Coordinator.PID {
		return errors.New("native repair lacks an exact manager-generation start witness")
	}
	var post *DEBRepairGenerationReceipt
	previous := closed.Records["armed.json"]
	for index, phase := range phases {
		name := "native-hook-" + phase + ".json"
		var ack nativeRepairDebtAcknowledgment
		if err := decode(name, &ack); err != nil {
			return err
		}
		if ack.Schema != "syswarden-native-repair-acknowledgment/v1" || ack.ExecutionSHA256 != digest || ack.ArmedSHA256 != closed.Records["armed.json"] || ack.Sequence != index+1 || ack.Phase != phase || ack.PreviousSHA256 != previous || ack.Native != started.Native || !nativeRepairDebtProcess(ack.Helper, 0700, 1) || ack.Helper.Executable != armed.Helper || ack.Helper.ParentPID != started.Native.PID || ack.Helper.PID == armed.Coordinator.PID || ack.Helper.Start < started.Native.Start {
			return errors.New("native repair callback sequence or native/helper lineage differs")
		}
		if err := CheckDEBRepairPhaseReceipt(plan.Schema, phase, plan.Source.Origin.Artifact.Artifact.SHA256, ack.Receipt); err != nil {
			return err
		}
		if phase == "post-install" {
			post = ack.Receipt
		}
		previous = closed.Records[name]
	}
	var completed nativeRepairDebtResult
	if err := decode("native-result.json", &completed); err != nil {
		return err
	}
	if completed.Schema != "syswarden-native-repair-result/v1" || completed.ExecutionSHA256 != digest || completed.Native != started.Native || completed.ExitCode != 0 || !completed.Completed || completed.OutputSHA256 != closed.Records["native-output.log"] || completed.LastAckSHA256 != previous {
		return errors.New("native repair has no positively witnessed original native completion")
	}
	if !reflect.DeepEqual(post, completed.Receipt) {
		return errors.New("native repair result differs from the original postinstall generation")
	}
	var observed nativeRepairDebtObservation
	if err := decode("observed.json", &observed); err != nil {
		return err
	}
	if err := attestNativeRepairDebtObservation(plan.Source.Observation, observed, plan.Source.Mode, true); err != nil {
		return err
	}
	var registration nativeRepairDebtRegistration
	if err := decode("registration.json", &registration); err != nil || registration != plan.Registration {
		return errors.Join(errors.New("native repair final registration differs from reviewed installed state"), err)
	}
	if recoveryRaw, exists := captured["recovery-approval.json"]; exists {
		var recovery nativeRepairDebtRecovery
		if err := nativeDebtJSON(recoveryRaw, &recovery); err != nil {
			return err
		}
		if err := validateNativeRepairDebtRecovery(recovery, digest, plan, "finalize-positive-result", observed, closed.Records); err != nil {
			return err
		}
	}
	var resources nativeRepairDebtResources
	if err := decode("resources-closed.json", &resources); err != nil {
		return err
	}
	if resources != (nativeRepairDebtResources{"syswarden-native-repair-resources-closed/v1", digest, true, true, true}) {
		return errors.New("native repair effect-bearing resources remain unresolved")
	}
	if err := nativeDebtRetainedHelper(root, "repair-helper", armed.Helper, uid, gid); err != nil {
		return err
	}
	// Reject abandoned intents, recovery guesses, foreign markers and surviving
	// transports. The active dispatcher in the sibling update root is checked by
	// the existing root inventory; this local reader grants no root exemption.
	inventory := append(append([]string(nil), required...), "terminal-closed.json", "repair-helper")
	slices.Sort(inventory)
	actual, err := nativeRepairDebtInventory(root)
	if err != nil || !slices.Equal(inventory, actual) {
		return errors.Join(errors.New("native repair terminal retains unknown or effect-bearing custody"), err)
	}
	for name, original := range captured {
		actual, err := read(name, nil)
		if err != nil || !bytes.Equal(actual, original) {
			return errors.New("native repair terminal witness changed during inspection")
		}
	}
	if err := nativeDebtRetainedHelper(root, "repair-helper", armed.Helper, uid, gid); err != nil {
		return err
	}
	confirmed, err := nativeRepairDebtInventory(root)
	after, statErr := root.Stat(".")
	namedAfter, namedErr := os.Lstat(root.Name())
	if err != nil || statErr != nil || namedErr != nil || !slices.Equal(inventory, confirmed) || !nativeDebtSameStat(before, after) || !nativeDebtSameStat(before, namedAfter) {
		return errors.New("native repair terminal directory changed during inspection")
	}
	return ctx.Err()
}

func nativeRepairDebtInventory(root *os.Root) ([]string, error) {
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	names, readErr := directory.Readdirnames(32)
	closeErr := directory.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) >= 32 {
		return nil, errors.New("native repair record inventory is unreadable or excessive")
	}
	slices.Sort(names)
	return names, nil
}

func nativeDebtRetainedHelper(root *os.Root, name string, expected nativeDebtRuntimeFile, uid, gid uint32) (result error) {
	return nativeDebtRetainedHelperVolume(root, name, expected, uid, gid, nil)
}

func nativeDebtRetainedHelperVolume(root *os.Root, name string, expected nativeDebtRuntimeFile, uid, gid uint32, volume *rpmDebtHelperVolume) (result error) {
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	before, err := file.Stat()
	if err != nil {
		return err
	}
	status, ok := before.Sys().(*syscall.Stat_t)
	if !ok || before.Mode() != 0700 || status.Uid != uid || status.Gid != gid || status.Nlink != 1 || status.Size != expected.Identity.Size || status.Size <= 0 || status.Size > 64<<20 {
		return errors.New("native retained helper metadata differs")
	}
	identity := nativeDebtFileIdentity{status.Dev, status.Ino, status.Mode, 0, 0, status.Nlink, status.Size, status.Mtim.Sec, status.Mtim.Nsec, status.Ctim.Sec, status.Ctim.Nsec}
	if volume != nil {
		if volume.Helper != expected || expected.Identity.Device == 0 {
			return errors.New("stopped RPM helper differs from the original armed identity")
		}
		if err := volume.verifyFile(root, file, status.Dev); err != nil {
			return err
		}
		expected.Identity.Device = status.Dev
	}
	if identity != expected.Identity {
		return errors.New("native retained helper inode differs")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, status.Size+1))
	if err != nil || n != status.Size || hex.EncodeToString(hash.Sum(nil)) != expected.SHA256 {
		return errors.New("native retained helper bytes differ")
	}
	if volume != nil {
		if err := volume.verifyFile(root, file, status.Dev); err != nil {
			return err
		}
	}
	after, statErr := file.Stat()
	named, namedErr := root.Lstat(name)
	if statErr != nil || namedErr != nil || !nativeDebtSameStat(before, after) || !nativeDebtSameStat(before, named) {
		return errors.New("native retained helper changed during inspection")
	}
	return nil
}
