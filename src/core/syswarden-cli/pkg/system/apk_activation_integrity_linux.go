//go:build linux

package system

import (
	"context"
	"errors"
	"os"
)

// Activation observes current closed lifecycle integrity. It does not consume
// removal authority, adopt aliases, replace targets or create upgrade custody.
func preflightAPKLauncherActivationAt(ctx context.Context, host string) (result error) {
	s, err := openAPKLauncherLifecycleStore(ctx, host, false)
	if err != nil {
		return err
	}
	h, err := inspectAPKLauncherLifecycleEvidenceStore(s, false, nil, false)
	if err != nil {
		return errors.Join(err, s.close())
	}
	defer func() { result = errors.Join(result, h.close()) }()
	if err := h.refuseActivationRetirement(); err != nil {
		return err
	}
	// Preserve existing conservative fresh/transfer admission in this bounded
	// correction. The new behavior concerns closed direct-target execution only.
	if h.execution == nil {
		if err := h.revalidate(); err != nil {
			return err
		}
		return preflightAPKActivationExclusionsAt(ctx, host)
	}
	if err := h.revalidateLifecycleEvidence(); err != nil {
		return err
	}
	targets, err := holdAPKActivationTargets(h.execution)
	if err != nil {
		return err
	}
	if targets != nil {
		defer func() { result = errors.Join(result, targets.Close()) }()
		if err := targets.Revalidate(); err != nil {
			return err
		}
	}
	return revalidateAPKActivationIntegrity(h, targets)
}

func revalidateAPKActivationIntegrity(h *apkLauncherLifecycleRemoval, targets *apkActivationTargetCustody) error {
	// Exclusions can hash retained historical payloads. Keep both actual
	// candidate descriptors pinned until these and all lifecycle reads finish.
	if err := preflightAPKActivationExclusionsAt(h.store.ctx, h.store.host); err != nil {
		return err
	}
	if err := h.refuseActivationRetirement(); err != nil {
		return err
	}
	if err := h.revalidateLifecycleEvidence(); err != nil {
		return err
	}
	if err := h.refuseActivationRetirement(); err != nil {
		return err
	}
	if targets != nil {
		// Lifecycle validation may reread large retained original images. End
		// with a bounded sweep of every earlier live target and parent.
		return targets.FinalSweep()
	}
	return h.store.ctx.Err()
}

func (h *apkLauncherLifecycleRemoval) refuseActivationRetirement() error {
	if _, err := h.store.directory.root.Lstat("pending.json"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("APK activation refuses pending launcher lifecycle custody")
	}
	if len(h.retirement) != 0 || len(h.terminal) != 0 {
		return errors.New("APK activation refuses launcher removal intent or terminal retirement")
	}
	if h.execution != nil {
		for _, name := range []string{"launcher-retirement.json", "launcher-quarantine-cli.json", "launcher-quarantine-tui.json"} {
			if _, err := h.execution.journal.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				return errors.New("APK activation refuses launcher retirement or quarantine custody")
			}
		}
	}
	return h.store.ctx.Err()
}

// A read-only target observation has no apkLauncherTargetCapability. Holding
// actual files and parents separately prevents the stored target approval from
// being mistaken for a current target check or for replacement permission.
type apkActivationTargetCustody struct {
	launcher *APKLauncherCustody
	expected apkLauncherTargetObservation
	files    [2]*os.File
	parents  [3]apkLauncherParent
}

func holdAPKActivationTargets(h *APKLauncherCustody) (_ *apkActivationTargetCustody, result error) {
	if h == nil || h.targetAuthority != nil {
		return nil, errors.New("APK activation requires a read-only committed launcher observer")
	}
	if err := h.Revalidate(); err != nil {
		return nil, err
	}
	if h.record.TargetProposalSHA256 == "" {
		for _, alias := range h.record.Aliases {
			if alias.Disposition == "retained-administrator" && alias.ProductDependency {
				return nil, errors.New("APK activation has no authenticated observation for retained launcher targets")
			}
		}
		return nil, nil
	}
	if h.targetRecords == nil {
		return nil, errors.New("APK activation target evidence is unavailable")
	}
	var expected apkLauncherTargetObservation
	if err := decodeAPKTransitionJSON(h.targetRecords.observation, &expected); err != nil {
		return nil, err
	}
	proof := &apkActivationTargetCustody{launcher: h, expected: expected}
	defer func() {
		if result != nil {
			result = errors.Join(result, proof.Close())
		}
	}()
	for i, path := range apkLauncherTargetParents {
		if expected.Parents[i].Path != path {
			return nil, errors.New("APK activation target parent role differs")
		}
		if err := h.pinParent(path, false); err != nil {
			return nil, err
		}
		identity, err := proof.currentParent(path)
		if err != nil || !apkLauncherSameParent(identity, expected.Parents[i].Identity) {
			return nil, errors.New("APK activation target parent authority differs from authenticated observation")
		}
		// Shared parent membership may legitimately change after migration.
		// Preserve historical identity/owner/mode and pin current full metadata
		// for stability during this inspection, not for permanent membership.
		proof.parents[i] = apkLauncherParent{Path: path, Identity: identity}
	}
	files, images, err := h.openTargetFiles()
	if err != nil {
		return nil, err
	}
	proof.files = files
	if images != expected.Targets {
		return nil, errors.New("APK activation target identity or bytes differ from authenticated observation")
	}
	if err := proof.Revalidate(); err != nil {
		return nil, err
	}
	return proof, nil
}

func (proof *apkActivationTargetCustody) Revalidate() error {
	if proof == nil || proof.launcher == nil {
		return errors.New("APK activation target custody is unavailable")
	}
	h := proof.launcher
	if h.targetAuthority != nil {
		return errors.New("APK activation observation acquired replacement authority")
	}
	if err := h.Revalidate(); err != nil {
		return err
	}
	if err := proof.sweepParents(); err != nil {
		return err
	}
	for i, file := range proof.files {
		if file == nil {
			return errors.New("APK activation target descriptor is closed")
		}
		image, err := readAPKLauncherTargetFile(h.ctx, h.anchor, proof.expected.Targets[i].Path, file)
		if err != nil || image != proof.expected.Targets[i] {
			return errors.Join(errors.New("APK activation target changed while held"), err)
		}
	}
	// Repeat every earlier alias and retained record check after the long reads,
	// then cheaply check both actual targets and parents again. Revalidation
	// itself hashes retained originals and cannot be the last live-target check.
	if err := h.Revalidate(); err != nil {
		return err
	}
	return proof.FinalSweep()
}

func (proof *apkActivationTargetCustody) currentParent(path string) (apkTransitionIdentity, error) {
	h := proof.launcher
	for _, held := range h.parents {
		if held.path != path {
			continue
		}
		named, err := h.anchor.Lstat(path)
		opened, openErr := held.root.Stat(".")
		namedID, idErr := apkLauncherIdentity(named)
		openedID, openedErr := apkLauncherIdentity(opened)
		if err != nil || openErr != nil || idErr != nil || openedErr != nil || namedID != openedID {
			return apkTransitionIdentity{}, errors.New("APK activation target parent named and held metadata differ")
		}
		return namedID, nil
	}
	return apkTransitionIdentity{}, errors.New("APK activation target parent is not pinned")
}

func (proof *apkActivationTargetCustody) sweepParents() error {
	for _, expected := range proof.parents {
		actual, err := proof.currentParent(expected.Path)
		if err != nil || actual != expected.Identity {
			return errors.New("APK activation target parent changed during inspection")
		}
	}
	return nil
}

// FinalSweep does not reread file contents. Full identity includes inode, link
// count, size, mode, owner and nanosecond mtime/ctime, so changes during later
// bounded evidence reads cannot leave an earlier target observation accepted.
func (proof *apkActivationTargetCustody) FinalSweep() error {
	if proof == nil || proof.launcher == nil || proof.launcher.targetAuthority != nil {
		return errors.New("APK activation final target custody is unavailable")
	}
	if err := proof.launcher.ctx.Err(); err != nil {
		return err
	}
	if err := proof.sweepParents(); err != nil {
		return err
	}
	for i, file := range proof.files {
		if file == nil {
			return errors.New("APK activation target descriptor is closed")
		}
		expected := proof.expected.Targets[i]
		named, namedErr := proof.launcher.anchor.Lstat(expected.Path)
		held, heldErr := file.Stat()
		namedID, namedIDErr := apkLauncherIdentity(named)
		heldID, heldIDErr := apkLauncherIdentity(held)
		if namedErr != nil || heldErr != nil || namedIDErr != nil || heldIDErr != nil || namedID != expected.Identity || heldID != expected.Identity {
			return errors.New("APK activation target identity changed after evidence reads")
		}
	}
	if err := proof.sweepParents(); err != nil {
		return err
	}
	return proof.launcher.ctx.Err()
}

func (proof *apkActivationTargetCustody) Close() error {
	if proof == nil {
		return nil
	}
	err := closeAPKLauncherTargetFiles(proof.files)
	proof.files = [2]*os.File{}
	return err
}
