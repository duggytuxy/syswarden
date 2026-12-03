//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"syscall"
)

// Dpkg retains the old regular executable through its postrm upgrade hook as
// the sole link at .dpkg-tmp. APK's zero-link replacement comparison cannot
// establish that intermediate custody. Admit it only with the exact live old
// process and original inode at that backup, plus the reviewed candidate at
// the canonical payload path. The shared APK comparison remains unchanged.
func verifyNativeUpdateCoordinator(ctx context.Context, directory *pinnedServiceDirectory, armed nativeUpdateArmed, phase string) error {
	return verifyNativeUpdateCoordinatorRecordAt(ctx, "/", directory, armed, phase)
}

func verifyNativeUpdateCoordinatorRecordAt(ctx context.Context, root string, directory *pinnedServiceDirectory, armed nativeUpdateArmed, phase string) error {
	current, err := observeAPKNativeProcess(ctx, armed.Coordinator.PID)
	if err != nil {
		return err
	}
	var execution nativeUpdateExecution
	raw, err := nativeUpdateRead(directory, "execution-plan.json", &execution)
	if err != nil || apkTransitionDigest(raw) != armed.ExecutionSHA256 {
		return errors.Join(errors.New("native coordinator execution evidence changed"), err)
	}
	var source *nativeActivationRuntimeFile
	if cooperativeDEBCoordinator(execution) {
		if !validSHA256(execution.PreparationSHA256) {
			return errors.New("DEB hook lacks its authenticated preparation")
		}
		preparation, err := openNativeUpdateDirectory(filepath.Join(filepath.Dir(directory.file.Name()), "preparation-"+execution.PreparationSHA256))
		if err != nil {
			return err
		}
		value, err := readDEBSourcePayload(preparation, execution.Original.SourcePayloadSHA256)
		if err := errors.Join(err, closeAPKExecutionDirectory(preparation)); err != nil {
			return err
		}
		source = &value
	}
	return verifyNativeUpdateCoordinatorAt(ctx, root, execution, current, armed.Coordinator, source, phase)
}

func cooperativeDEBCoordinator(execution nativeUpdateExecution) bool {
	return execution.Format == packageFormatDEB && nativeDEBCooperativeSource(execution.SourceContract) && execution.SourceExecutableFence == ""
}

func verifyNativeUpdateCoordinatorAt(ctx context.Context, root string, execution nativeUpdateExecution, current, original apkNativeProcess, source *nativeActivationRuntimeFile, phase string) error {
	if ctx == nil {
		return errors.New("native coordinator observation requires context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if execution.Format == packageFormatDEB && nativeDEBCooperativeSource(execution.SourceContract) {
		if !cooperativeDEBCoordinator(execution) || source == nil {
			return errors.New("DEB hook lacks its original installed CLI binding")
		}
		return attestDEBProcessPhase(ctx, root, qualificationPackageCLIPath, execution.CandidateCLISHA256, current, original, *source, phase)
	}
	if source != nil {
		return errors.New("installed DEB CLI binding conflicts with the execution contract")
	}
	if current == original || execution.Format == packageFormatRPM && sameAPKCoordinatorProcess(current, original, "post-upgrade") {
		return nil
	}
	return errors.New("native coordinator process changed")
}

// The retained source inode starts with one canonical name, has one backup
// name during postrm, and has no name after configuration. Link operations can
// share a ctime tick. All other identity fields must remain exact throughout.
func matchesDEBSourcePhase(actual, original apkTransitionIdentity, phase string) bool {
	if original.Links != 1 {
		return false
	}
	switch phase {
	case "pre-remove", "pre-install":
		return actual == original
	case "post-remove":
		if actual.Links != 1 {
			return false
		}
	case "post-install":
		if actual.Links != 0 {
			return false
		}
	default:
		return false
	}
	actual.Links = original.Links
	actual.ChangedSec, actual.ChangedNS = original.ChangedSec, original.ChangedNS
	return actual == original
}

func sameDEBInode(first, second apkTransitionIdentity) bool {
	return first.Device == second.Device && first.Inode == second.Inode
}

func attestDEBProcessPhase(ctx context.Context, root, member, candidateDigest string, current, original apkNativeProcess, source nativeActivationRuntimeFile, phase string) (result error) {
	if ctx == nil || (member != qualificationPackageCLIPath && member != nativeActivationCorePath) || !validSHA256(candidateDigest) || !validSHA256(source.SHA256) || source.Identity.Device == 0 || source.Identity.Inode == 0 || source.Identity.Links != 1 {
		return errors.New("DEB process phase authority is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if sameDEBInode(original.Executable.Identity, source.Identity) {
		if original.Executable != source || !matchesDEBSourcePhase(current.Executable.Identity, source.Identity, phase) {
			return errors.New("DEB process no longer holds the original installed executable for this phase")
		}
		normalized := current
		normalized.Executable.Identity = original.Executable.Identity
		if normalized != original {
			return errors.New("DEB installed process identity or bytes changed")
		}
	} else if member != qualificationPackageCLIPath || (original.Executable.SHA256 != candidateDigest && original.Executable.SHA256 != source.SHA256) || current != original {
		return errors.New("DEB external coordinator identity or bytes changed")
	}

	// Keep the opened inodes until the second independent walk has checked the
	// names, contents, ancestry and absences. A freed inode cannot be recycled
	// between the two observations.
	var first *nativeOpenRCRead
	var firstRoot os.FileInfo
	for pass := 0; pass < 2; pass++ {
		host, err := os.OpenRoot(root)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, host.Close()) }()
		reader := debCoordinatorReader(host)
		info, err := host.Stat(".")
		if err != nil || !reader.trusted(info, true, false) {
			return errors.Join(errors.New("DEB coordinator payload root is unsafe"), err)
		}
		for _, suffix := range []string{".dpkg-new", ".dpkg-old"} {
			if err := reader.absent(member + suffix); err != nil {
				return err
			}
		}
		if phase == "post-remove" {
			file, backup, err := openDEBCoordinatorPayload(reader, member+".dpkg-tmp")
			if err != nil {
				return err
			}
			defer func() { result = errors.Join(result, file.Close()) }()
			if backup.SHA256 != source.SHA256 || !matchesDEBSourcePhase(backup.Identity, source.Identity, phase) {
				return errors.New("DEB backup differs from the original installed executable")
			}
		} else if err := reader.absent(member + ".dpkg-tmp"); err != nil {
			return err
		}
		file, named, err := openDEBCoordinatorPayload(reader, member)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, file.Close()) }()
		switch phase {
		case "pre-remove", "pre-install":
			if named != source {
				return errors.New("DEB source executable changed before unpack")
			}
		case "post-remove", "post-install":
			if named.SHA256 != candidateDigest || sameDEBInode(named.Identity, source.Identity) {
				return errors.New("DEB canonical executable is not the reviewed replacement")
			}
		default:
			return errors.New("unexpected DEB hook phase")
		}
		if pass == 0 {
			first, firstRoot = reader, info
		} else if !os.SameFile(firstRoot, info) || firstRoot.Mode() != info.Mode() || !sameNativeOpenRCProofs(first.proofs, reader.proofs) {
			return errors.New("DEB executable names or ancestors changed during observation")
		}
	}
	confirmed, err := observeAPKNativeProcess(ctx, current.PID)
	if err != nil || confirmed != current {
		return errors.Join(errors.New("DEB process changed during phase observation"), err)
	}
	return ctx.Err()
}

func debCoordinatorReader(host *os.Root) *nativeOpenRCRead {
	return &nativeOpenRCRead{host: nativeOpenRCObserver{root: host.Name(), uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}, root: host, proofs: map[string]nativeOpenRCProof{}} // #nosec G115 -- Linux effective user and group IDs fit uint32.
}

func openDEBCoordinatorPayload(reader *nativeOpenRCRead, name string) (retained *os.File, value nativeActivationRuntimeFile, result error) {
	before, parent, err := reader.entry(name)
	if err != nil {
		return nil, value, err
	}
	defer func() {
		if err := parent.Close(); err != nil {
			result = errors.Join(result, err)
			if retained != nil {
				result = errors.Join(result, retained.Close())
				retained = nil
			}
		}
	}()
	if !reader.trusted(before, false, false) || before.Mode() != 0750 || before.Size() <= 0 || before.Size() > maximumAPKExecutionHelperBytes {
		return nil, value, errors.New("DEB coordinator payload metadata is unsafe")
	}
	file, err := parent.OpenFile(path.Base(name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, value, err
	}
	value, err = historicalNativeFile(file)
	after, nameErr := parent.Lstat(path.Base(name))
	if err != nil || nameErr != nil || value.Identity != apkTransitionStat(before.Sys().(*syscall.Stat_t)) || !sameWireGuardDefinitionIdentity(before, after) {
		return nil, value, errors.Join(errors.New("DEB coordinator payload changed during bounded read"), err, nameErr, file.Close())
	}
	reader.proofs[name] = nativeOpenRCProof{identity: after, content: value.SHA256}
	return file, value, nil
}

// Check each cooperative dpkg phase before normalizing the running core for
// the independent host protection comparison.
func attestNativeUpdateHookObservationAt(ctx context.Context, root string, plan *nativeUpdatePreparation, current nativeUpdateObservation, phase string) error {
	if plan == nil {
		return errors.New("native hook lacks its authenticated preparation")
	}
	after := nativeUpdateAfterPhase(plan.Format, phase)
	if plan.Format == packageFormatDEB && nativeDEBCooperativeSource(plan.SourceContract) && plan.Mode == "active" {
		if plan.historical != nil || plan.Original.Core == nil || current.Core == nil {
			return errors.New("cooperative DEB hook lacks its original running core")
		}
		candidate, ok := nativeUpdateArchiveMember(plan.Candidate.Archive, nativeActivationCorePath)
		if !ok || candidate.Mode != 0750 || candidate.Kind != "file" {
			return errors.New("DEB original core lacks its authenticated candidate member")
		}
		if err := attestDEBProcessPhase(ctx, root, nativeActivationCorePath, candidate.SHA256, *current.Core, *plan.Original.Core, plan.Original.Core.Executable, phase); err != nil {
			return err
		}
		current.Core = plan.Original.Core
	}
	return attestNativeUpdateObservation(plan.Original, current, plan.Mode, after)
}
