//go:build linux

package system

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

type rpmRescueMachine struct {
	MachineSHA256        string `json:"machine_sha256"`
	RootFilesystemSHA256 string `json:"root_filesystem_sha256"`
	BootSHA256           string `json:"boot_sha256"`
}

// Require canonical, nonzero kernel or operating-system identifiers before
// deriving domain-specific digests. The review does not display raw IDs.
func rpmRescueID(raw []byte, dashed bool) (string, error) {
	id := strings.ToLower(strings.TrimSuffix(string(raw), "\n"))
	if dashed {
		if !apkRemovalBootIDPattern.MatchString(id) {
			return "", errors.New("RPM rescue UUID is malformed")
		}
		id = strings.ReplaceAll(id, "-", "")
	}
	if len(id) != 32 || id == strings.Repeat("0", 32) || id == strings.Repeat("f", 32) {
		return "", errors.New("RPM rescue identity is absent or invalid")
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", errors.New("RPM rescue identity is not hexadecimal")
	}
	return id, nil
}

func readRPMRescueHostID(path string, sysfs bool) (_ string, result error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { result = errors.Join(result, f.Close()) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Uid != 0 || st.Gid != 0 {
		return "", errors.Join(errors.New("RPM rescue identity file is unprotected"), err)
	}
	if sysfs {
		var filesystem unix.Statfs_t
		if err := unix.Fstatfs(fd, &filesystem); err != nil || filesystem.Type != unix.SYSFS_MAGIC {
			return "", errors.Join(errors.New("RPM rescue hardware identification requires kernel sysfs"), err)
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil || len(raw) > 64 {
		return "", errors.Join(errors.New("RPM rescue identity exceeds its bound"), err)
	}
	return rpmRescueID(raw, sysfs)
}

func captureRPMRescueMachine(stopped bool) (machine rpmRescueMachine, result error) {
	var root, initRoot unix.Stat_t
	if err := errors.Join(unix.Stat("/", &root), unix.Stat("/proc/1/root", &initRoot)); err != nil {
		return machine, err
	}
	ns, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return machine, err
	}
	initNS, err := os.Readlink("/proc/1/ns/mnt")
	if err != nil || unix.Major(root.Dev) == 0 {
		return machine, errors.Join(errors.New("RPM rescue requires a block-backed root and kernel mount namespace"), err)
	}
	if stopped {
		if ns == initNS || root.Dev == initRoot.Dev {
			return machine, errors.New("RPM rescue verification requires a separate target filesystem in a private mount namespace")
		}
	} else if ns != initNS || root.Dev != initRoot.Dev || root.Ino != initRoot.Ino {
		return machine, errors.New("RPM rescue preparation requires the running system's root and mount namespace")
	}
	var scratch unix.Statfs_t
	if err := unix.Statfs("/run", &scratch); err != nil || scratch.Type != unix.TMPFS_MAGIC {
		return machine, errors.Join(errors.New("RPM rescue requires temporary query storage on tmpfs at /run"), err)
	}
	osID, err := readRPMRescueHostID("/etc/machine-id", false)
	if err != nil {
		return machine, err
	}
	hardwareID, err := readRPMRescueHostID("/sys/devices/virtual/dmi/id/product_uuid", true)
	if err != nil {
		return machine, err
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil {
		return machine, err
	}
	// FS_IOC_GETFSUUID reads the mounted superblock's external UUID directly.
	// Block device numbers and udev aliases can change between the two boots.
	f, err := os.Open("/")
	if err != nil {
		return machine, err
	}
	defer func() { result = errors.Join(result, f.Close()) }()
	var current unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &current); err != nil || current.Dev != root.Dev || current.Ino != root.Ino {
		return machine, errors.Join(errors.New("RPM rescue root filesystem changed"), err)
	}
	filesystemID, err := rpmRescueFilesystemID(f)
	if err != nil {
		return machine, err
	}
	machine.MachineSHA256 = apkTransitionDigest([]byte("syswarden-rpm-rescue-machine/v1\n" + osID + "\n" + hardwareID))
	machine.RootFilesystemSHA256 = apkTransitionDigest([]byte("syswarden-rpm-rescue-filesystem/v1\n" + filesystemID))
	machine.BootSHA256 = apkTransitionDigest([]byte("syswarden-rpm-rescue-boot/v1\n" + boot))
	return machine, nil
}

func rpmRescueFilesystemID(f *os.File) (string, error) {
	// Linux AMD64 _IOR(0x15, 0, struct fsuuid2), with a one-byte length and
	// a fixed 16-byte kernel output. Only a read-only filesystem query is issued.
	const getFSUUID = 0x80111500
	var wire [17]byte
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), getFSUUID, uintptr(unsafe.Pointer(&wire[0]))) // #nosec G103 -- The fixed Linux UAPI request writes exactly 17 bytes to the live array.
	runtime.KeepAlive(f)
	if errno != 0 {
		return "", errors.Join(errors.New("RPM rescue requires a kernel-observed 16-byte root filesystem UUID"), errno)
	}
	if wire[0] != 16 {
		return "", errors.New("RPM rescue root filesystem UUID must contain 16 bytes")
	}
	return rpmRescueID([]byte(hex.EncodeToString(wire[1:])), false)
}

type rpmRescueArtifact struct {
	Version         string         `json:"version"`
	Artifact        updateArtifact `json:"artifact"`
	ManifestSHA256  string         `json:"manifest_sha256"`
	SignatureSHA256 string         `json:"signature_sha256"`
}

type rpmRescueNative struct {
	RepairAuthoritySHA256  string            `json:"repair_authority_sha256,omitempty"`
	Source                 rpmRescueArtifact `json:"source"`
	Candidate              rpmRescueArtifact `json:"candidate"`
	InstalledHeadersSHA256 string            `json:"installed_headers_sha256"`
	ReasonsSHA256          string            `json:"reasons_sha256"`
	RuntimeFilesSHA256     string            `json:"runtime_files_sha256"`
	CandidateCLISHA256     string            `json:"candidate_cli_sha256"`
	TriggerInventorySHA256 string            `json:"trigger_inventory_sha256"`
	TriggerGroupsForReview int               `json:"trigger_groups_for_review"`
}

type rpmRescuePreparation struct {
	Repair                   *rpmRescueRepairAuthority `json:"repair,omitempty"`
	BackupParent             *rpmRescueBackupReview    `json:"shared_backup_parent,omitempty"`
	ColdProtectionSHA256     string                    `json:"cold_protection_sha256,omitempty"`
	ControllerSHA256         string                    `json:"controller_session_sha256,omitempty"`
	Schema                   string                    `json:"schema"`
	Machine                  rpmRescueMachine          `json:"machine"`
	Native                   rpmRescueNative           `json:"native"`
	Mode                     string                    `json:"source_runtime_mode"`
	BootSequence             []string                  `json:"required_boot_sequence"`
	NativeStateSHA256        string                    `json:"ordinary_native_state_sha256"`
	HostSHA256               string                    `json:"ordinary_host_sha256"`
	DiskAdministratorSHA256  string                    `json:"disk_administrator_sha256"`
	AdministratorSHA256      string                    `json:"administrator_sha256"`
	ExecutionAuthorized      bool                      `json:"execution_authorized"`
	RuntimeActivationPending bool                      `json:"runtime_activation_pending"`
}

func verifyRPMRescueCoordinator(ctx context.Context, expected string) error {
	self, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || self.Executable.SHA256 != expected {
		return errors.Join(errors.New("RPM rescue review requires the coordinator from its approved signed RPM"), err)
	}
	return nil
}

func rpmRescueNativeState(ctx context.Context, plan *nativeUpdatePreparation, state *nativeRPMStateObservation) (out rpmRescueNative, err error) {
	if plan.rpmRepair != nil {
		out.RepairAuthoritySHA256, err = nativeRPMStateDigest(plan.rpmRepair)
		if err != nil {
			return out, err
		}
	}
	input := nativeObservationInputsForUpdate(plan)
	input.rpmState = state
	if _, err := nativeRPMSelectedHeader(input, false); err != nil {
		return out, err
	}
	triggers, err := observeNativeRPMTriggers(ctx, input)
	if err != nil {
		var pending *nativeRPMFileTriggerRefusal
		if !errors.As(err, &pending) || pending.StateSHA256 != state.ProofSHA256 || len(pending.Triggers) == 0 {
			return out, err
		}
		if state.StoppedPlugins != nil {
			if err := checkRPMRescueVendorTriggerGroups(pending.Triggers); err != nil {
				return out, err
			}
		}
		out.TriggerGroupsForReview = len(pending.Triggers)
		triggers, err = nativeRPMStateDigest(pending.Triggers)
		if err != nil {
			return out, err
		}
	}
	out.TriggerInventorySHA256 = triggers
	coordinator, ok := nativeUpdateArchiveMember(plan.Candidate.Archive, qualificationPackageCLIPath)
	if !ok || coordinator.Kind != "file" || !validSHA256(coordinator.SHA256) {
		return out, errors.New("RPM rescue candidate coordinator is absent from the signed archive")
	}
	out.CandidateCLISHA256 = coordinator.SHA256
	out.Source = rpmRescueArtifact{plan.Source.Version, plan.Source.Artifact, plan.Source.ManifestSHA256, plan.Source.SignatureSHA256}
	out.Candidate = rpmRescueArtifact{plan.Candidate.Version, plan.Candidate.Artifact, plan.Candidate.ManifestSHA256, plan.Candidate.SignatureSHA256}

	out.InstalledHeadersSHA256, err = nativeRPMStateDigest(state.Headers)
	if err != nil {
		return out, err
	}
	out.ReasonsSHA256 = apkTransitionDigest([]byte(state.Reasons))
	// Device and inode numbers can change after the disk is mounted by the rescue
	// kernel. Each boot independently verifies custody before comparing content.
	type runtimeFile struct {
		Path           string
		SHA256         string
		Mode, UID, GID uint32
	}
	files := make([]runtimeFile, len(state.Runtime))
	for i, entry := range state.Runtime {
		files[i] = runtimeFile{entry.Path, entry.SHA256, entry.Identity.Mode, entry.Identity.UID, entry.Identity.GID}
	}
	out.RuntimeFilesSHA256, err = nativeRPMStateDigest(files)
	return out, err
}

// PrepareNativeRPMRescue observes the ordinary boot only. It never writes an
// approval, opens a persistent journal, or enters a package transaction.
func PrepareNativeRPMRescue(ctx context.Context, request NativeUpdateRequest, nft func(context.Context) (string, error)) (*NativeUpdateReview, error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if request.Mode != "inactive" || nft == nil {
		return nil, errors.New("RPM rescue preparation currently requires an inactive source")
	}
	if err := request.validateRPMVersions(); err != nil {
		return nil, err
	}
	if err := request.rpmRepair.reviewJournal(ctx); err != nil {
		return nil, err
	}
	name, format, err := inspectNativeUpdatePreparationSource(ctx)
	if err != nil || !validNativeProductPackageName(name) || format != packageFormatRPM {
		return nil, errors.Join(errors.New("RPM rescue preparation requires the installed cooperative product RPM"), err)
	}
	machine, err := captureRPMRescueMachine(false)
	if err != nil {
		return nil, err
	}
	record := rpmRescuePreparation{Repair: request.rpmRepair}
	err = withNativeRPMPreflight(ctx, request, name, false, func(plan *nativeUpdatePreparation, state *nativeRPMStateObservation, _ *nativeRPMConsumerCustody) error {
		var err error
		record.Native, err = rpmRescueNativeState(ctx, plan, state)
		if err != nil {
			return err
		}
		if err := verifyRPMRescueCoordinator(ctx, record.coordinator()); err != nil {
			return err
		}
		input := nativeObservationInputsForUpdate(plan)
		input.rpmState = state
		var witness nativeUpdateHostWitness
		witness, _, _, err = captureNativeUpdateHostWitnessInputs(ctx, input, nft)
		if err == nil {
			record.HostSHA256, err = witness.digest()
		}
		if err == nil {
			_, portErr := os.Lstat("/dev/virtio-ports/" + rpmRescuePort)
			if portErr == nil {
				record.ColdProtectionSHA256, err = rpmRescueRunningProtection(ctx, input, witness)
				if err == nil {
					record.BackupParent, err = observeRPMRescueBackup(ctx, state)
				}
			} else if !errors.Is(portErr, os.ErrNotExist) {
				err = portErr
			}
		}
		if err != nil {
			return errors.Join(errors.New("RPM rescue running host observation failed"), err)
		}
		record.AdministratorSHA256, err = observeNativeUpdateAdministratorInputs(ctx, input, false, false)
		if err != nil {
			return errors.Join(errors.New("RPM rescue administrator observation failed"), err)
		}
		record.NativeStateSHA256 = state.ProofSHA256
		record.DiskAdministratorSHA256, err = observeRPMRescueDiskAdministrator(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	current, err := captureRPMRescueMachine(false)
	if err != nil || current != machine {
		return nil, errors.Join(errors.New("RPM rescue machine, filesystem or boot changed during preparation"), err)
	}
	record.Schema = "syswarden-rpm-rescue-preparation/v2"
	record.ControllerSHA256, err = captureRPMRescueSession(ctx, "ordinary", machine, record.Native, "", "")
	if err != nil {
		return nil, err
	}
	if record.ControllerSHA256 == "" {
		if name != baseNativePackageName || record.Repair != nil {
			return nil, errors.New("full RPM rescue requires a stopped-target controller and cold protection review")
		}
		record.ColdProtectionSHA256 = ""
		record.BackupParent = nil
	}
	if record.ControllerSHA256 != "" {
		if record.BackupParent == nil || !record.BackupParent.valid() || !validSHA256(record.ColdProtectionSHA256) {
			return nil, errors.New("ordinary RPM controller or its reviewed inputs changed")
		}
		record.Schema = "syswarden-rpm-rescue-preparation/v4"
		if record.Repair != nil {
			record.Schema = "syswarden-rpm-rescue-preparation/v6"
		}
		if name == compatibilityNativePackageName {
			record.Schema = "syswarden-rpm-rescue-preparation/v5"
		}
	}
	record.Machine = machine
	record.Mode = request.Mode
	record.BootSequence = []string{"ordinary", "stopped-target-rescue", "cold-return"}
	record.RuntimeActivationPending = true
	raw, err := apkExecutionJSON(record)
	if err != nil {
		return nil, err
	}
	return &NativeUpdateReview{SHA256: apkTransitionDigest(raw), Record: raw, RuntimeActivationPending: true}, ctx.Err()
}

func (record rpmRescuePreparation) validProfile() bool {
	name := record.Native.Source.Artifact.PackageName
	if name != record.Native.Candidate.Artifact.PackageName {
		return false
	}
	if record.Schema != "syswarden-rpm-rescue-preparation/v6" && (record.Repair != nil || record.Native.RepairAuthoritySHA256 != "") {
		return false
	}
	switch record.Schema {
	case "syswarden-rpm-rescue-preparation/v2":
		return name == baseNativePackageName && record.ControllerSHA256 == "" && record.ColdProtectionSHA256 == "" && record.BackupParent == nil
	case "syswarden-rpm-rescue-preparation/v4":
		if name != baseNativePackageName {
			return false
		}
	case "syswarden-rpm-rescue-preparation/v5":
		if name != compatibilityNativePackageName {
			return false
		}
	case "syswarden-rpm-rescue-preparation/v6":
		a := record.Repair
		if a == nil || name != baseNativePackageName || record.Native.Source != record.Native.Candidate || record.Native.Source != a.Original || !validSHA256(a.OriginExecution) || !validSHA256(a.OriginClosure) || !validSHA256(a.OriginPreparation) || !validSHA256(a.CoordinatorCLI) || a.Coordinator.Artifact.PackageName != baseNativePackageName || !validSHA256(a.Coordinator.Artifact.SHA256) || !validSHA256(a.Coordinator.ManifestSHA256) || !validSHA256(a.Coordinator.SignatureSHA256) {
			return false
		}
		digest, err := nativeRPMStateDigest(a)
		if err != nil || digest != record.Native.RepairAuthoritySHA256 {
			return false
		}
	default:
		return false
	}
	return validSHA256(record.ControllerSHA256) && validSHA256(record.ColdProtectionSHA256) && record.BackupParent != nil && record.BackupParent.valid()
}

func decodeRPMRescuePreparation(raw []byte, approval string) (record rpmRescuePreparation, err error) {
	if len(raw) == 0 || len(raw) > 32768 || !validSHA256(approval) || apkTransitionDigest(raw) != approval {
		return record, errors.New("RPM rescue requires the operator's exact ordinary preparation digest")
	}
	if err = json.Unmarshal(raw, &record); err != nil {
		return record, err
	}
	canonical, err := apkExecutionJSON(record)
	if err != nil || !bytes.Equal(canonical, raw) || !record.validProfile() || record.Mode != "inactive" || record.ExecutionAuthorized || !record.RuntimeActivationPending ||
		!slices.Equal(record.BootSequence, []string{"ordinary", "stopped-target-rescue", "cold-return"}) {
		return record, errors.New("RPM rescue scope is noncanonical or lacks the complete stopped-target reboot sequence")
	}
	request := NativeUpdateRequest{rpmRepair: record.Repair, SourceVersion: record.Native.Source.Version, CandidateVersion: record.Native.Candidate.Version}
	if err := request.validateRPMVersions(); err != nil {
		return record, err
	}
	for _, role := range []rpmRescueArtifact{record.Native.Source, record.Native.Candidate} {
		target, err := nativeUpdateTarget(role.Version, packageFormatRPM, record.Native.Source.Artifact.PackageName)
		artifact := role.Artifact
		if err != nil || artifact.PackageName != target.packageName || artifact.OS != target.os || artifact.Architecture != target.architecture ||
			artifact.Format != target.format || artifact.Filename != target.filename || artifact.Size <= 0 || artifact.Size > nativeRPMQueryFileLimit ||
			!validSHA256(artifact.SHA256) || !validSHA256(role.ManifestSHA256) || !validSHA256(role.SignatureSHA256) {
			return record, errors.New("RPM rescue scope has an invalid signed package identity")
		}
	}
	if (record.Native.Source.Artifact.SHA256 == record.Native.Candidate.Artifact.SHA256) != (record.Repair != nil) || record.Native.TriggerGroupsForReview < 0 {
		return record, errors.New("RPM rescue scope has ambiguous packages or trigger groups")
	}
	for _, digest := range []string{
		record.Machine.MachineSHA256, record.Machine.RootFilesystemSHA256, record.Machine.BootSHA256,
		record.NativeStateSHA256, record.HostSHA256, record.AdministratorSHA256, record.DiskAdministratorSHA256, record.Native.InstalledHeadersSHA256,
		record.Native.ReasonsSHA256, record.Native.RuntimeFilesSHA256, record.Native.CandidateCLISHA256, record.Native.TriggerInventorySHA256,
	} {
		if !validSHA256(digest) {
			return record, errors.New("RPM rescue ordinary machine, runtime or evidence binding is incomplete")
		}
	}
	return record, nil
}

func checkRPMRescueBootBinding(ordinary, rescue rpmRescueMachine) error {
	if rescue.MachineSHA256 != ordinary.MachineSHA256 || rescue.RootFilesystemSHA256 != ordinary.RootFilesystemSHA256 || rescue.BootSHA256 == ordinary.BootSHA256 {
		return errors.New("RPM rescue requires the approved machine and target on a distinct rescue boot")
	}
	return nil
}

type rpmRescueScriptlet struct {
	Role   string `json:"role"`
	Phase  string `json:"phase"`
	SHA256 string `json:"sha256"`
}

func rpmRescueScriptlets(plan *nativeUpdatePreparation, state *nativeRPMStateObservation) ([4]rpmRescueScriptlet, error) {
	var scripts [4]rpmRescueScriptlet
	if plan == nil || state == nil || len(state.Packages) != 2 {
		return scripts, errors.New("RPM rescue needs both signed native headers for the scriptlet review")
	}
	for i, action := range []struct {
		role, phase, tag, name string
		position               int
	}{
		{"candidate", "pre-install", "PREIN", "preinst", 1}, {"candidate", "post-install", "POSTIN", "postinst", 1},
		{"source", "pre-remove", "PREUN", "prerm", 0}, {"source", "post-remove", "POSTUN", "postrm", 0},
	} {
		h := state.Packages[action.position].Header
		script, program := h.Tags[action.tag], h.Tags[action.tag+"PROG"]
		if !script.Present || script.Kind != "string" || len(script.Strings) != 1 || len(script.Strings[0]) == 0 || !program.Present || len(program.Strings) != 1 || string(program.Strings[0]) != "/bin/sh" {
			return scripts, errors.New("RPM rescue scriptlet interpreter or body is unverified")
		}
		body := script.Strings[0]
		archive := plan.Source.Archive
		if action.position == 1 {
			archive = plan.Candidate.Archive
		}
		sha := apkTransitionDigest(body)
		found := 0
		for _, entry := range archive.Scripts {
			if entry.Name == action.name && entry.Size == int64(len(body)) && entry.SHA256 == sha {
				found++
			}
		}
		if found != 1 {
			return scripts, errors.New("RPM rescue scriptlet differs between the native and signed archive inventories")
		}
		scripts[i] = rpmRescueScriptlet{action.role, action.phase, sha}
	}
	return scripts, nil
}

// VerifyNativeRPMRescueScope checks the operator-approved ordinary review digest
// and reauthenticates both signed bundles from a distinct mounted target. A
// matching review alone cannot establish exclusive media custody or start DNF.
func VerifyNativeRPMRescueScope(ctx context.Context, reviewPath, approval, sourceBundle, candidateBundle string) (_ *NativeUpdateReview, result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	record, err := readRPMRescuePreparation(reviewPath, approval)
	if err != nil {
		return nil, err
	}
	if err := record.Repair.reviewJournal(ctx); err != nil {
		return nil, err
	}
	machine, err := captureRPMRescueMachine(true)
	if err != nil {
		return nil, err
	}
	if err := checkRPMRescueBootBinding(record.Machine, machine); err != nil {
		return nil, err
	}
	request := NativeUpdateRequest{rpmRepair: record.Repair, Mode: record.Mode, SourceVersion: record.Native.Source.Version, SourceBundle: sourceBundle, CandidateVersion: record.Native.Candidate.Version, CandidateBundle: candidateBundle}
	var scripts [4]rpmRescueScriptlet
	var pluginCount int
	var pluginSHA, vendorSHA string
	err = withNativeRPMPreflight(ctx, request, record.Native.Source.Artifact.PackageName, true, func(plan *nativeUpdatePreparation, state *nativeRPMStateObservation, _ *nativeRPMConsumerCustody) error {
		current, err := rpmRescueNativeState(ctx, plan, state)
		if err != nil || current != record.Native {
			return errors.Join(errors.New("RPM rescue package pair, installed state, runtime inputs or trigger inventory differs from the approved ordinary review"), err)
		}
		if err := verifyRPMRescueCoordinator(ctx, record.coordinator()); err != nil {
			return err
		}
		disk, err := observeRPMRescueDiskAdministrator(ctx)
		if err != nil || disk != record.DiskAdministratorSHA256 {
			return errors.Join(errors.New("RPM rescue target administrator files differ from the approved ordinary boot"), err)
		}
		scripts, err = rpmRescueScriptlets(plan, state)
		if err != nil {
			return err
		}
		if state.StoppedPlugins == nil {
			return errors.New("RPM rescue configured plugin review is missing")
		}
		if record.BackupParent != nil {
			observed, e := observeRPMRescueBackup(ctx, state)
			if e != nil || *observed != *record.BackupParent || observed.Action == rpmRescueCreateParent && !state.StoppedPlugins.BackupUnclaimed {
				return errors.Join(errors.New("stopped shared backup parent differs from the ordinary authority or is claimed by an RPM"), e)
			}
		}
		pluginCount = len(state.StoppedPlugins.Plugins)
		vendorSHA, err = nativeRPMStateDigest(state.StoppedPlugins.VendorHeaders)
		if err != nil {
			return err
		}
		pluginSHA, err = nativeRPMStateDigest(state.StoppedPlugins)
		return err
	})
	if err != nil {
		return nil, err
	}
	current, err := captureRPMRescueMachine(true)
	if err != nil || current != machine {
		return nil, errors.Join(errors.New("RPM rescue target changed during scope verification"), err)
	}
	if record.ControllerSHA256 != "" {
		if _, err := captureRPMRescueSession(ctx, "verify", machine, record.Native, approval, record.ControllerSHA256); err != nil {
			return nil, err
		}
	}
	verified := struct {
		Schema              string                `json:"schema"`
		OrdinarySHA256      string                `json:"ordinary_sha256"`
		RescueBootSHA256    string                `json:"rescue_boot_sha256"`
		Scriptlets          [4]rpmRescueScriptlet `json:"scriptlets"`
		ConfiguredPlugins   int                   `json:"configured_plugin_count"`
		PluginInputsSHA256  string                `json:"plugin_inputs_sha256"`
		VendorHeadersSHA256 string                `json:"vendor_headers_sha256"`
		ExecutionAuthorized bool                  `json:"execution_authorized"`
	}{"syswarden-rpm-rescue-scope-check/v3", approval, machine.BootSHA256, scripts, pluginCount, pluginSHA, vendorSHA, false}
	wire, err := apkExecutionJSON(verified)
	if err != nil {
		return nil, err
	}
	return &NativeUpdateReview{SHA256: apkTransitionDigest(wire), Record: wire, RuntimeActivationPending: true}, ctx.Err()
}

func readRPMRescuePreparation(reviewPath, approval string) (_ rpmRescuePreparation, result error) {
	if !filepath.IsAbs(reviewPath) || filepath.Clean(reviewPath) != reviewPath {
		return rpmRescuePreparation{}, errors.New("RPM rescue requires a protected absolute ordinary review path")
	}
	d, err := openQualificationBundle(filepath.Dir(reviewPath), 0)
	if err != nil {
		return rpmRescuePreparation{}, err
	}
	defer func() { result = errors.Join(result, d.Close()) }()
	raw, err := readQualificationBundleFile(d, filepath.Base(reviewPath), 32768, 0)
	if err != nil {
		return rpmRescuePreparation{}, err
	}
	return decodeRPMRescuePreparation(raw, approval)
}
