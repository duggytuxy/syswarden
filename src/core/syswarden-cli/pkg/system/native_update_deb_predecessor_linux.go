//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The preinst still sees the predecessor. Postinst sees the replacement and
// must preserve only the original shared directories. Neither map is a grant
// of ownership or a removal origin.
type nativeHistoricalDEBPredecessor struct {
	candidate *nativeUpdateDEBCandidateGeneration
	backend   *debFinishBackend
	members   []nativeUpdateMember
	original  map[string]debInstallObject
}

func nativeHistoricalDEBShared(member nativeUpdateMember) bool {
	return member.Kind == "parent" || member.Kind == "directory" && slices.Contains(nativeDEBSharedParents, member.Path)
}

func nativeHistoricalDEBMembers(plan *nativeUpdatePreparation) ([]nativeUpdateMember, error) {
	if plan == nil || !nativeUpdateHistoricalDEBRelations(plan) {
		return nil, errors.New("Debian predecessor generation requires the authenticated historical source")
	}
	if _, err := nativeUpdateHistoricalSource(plan.Format, plan.Source.Version, plan.PackageName, plan.Source.Archive.Scripts); err != nil {
		return nil, err
	}
	members := slices.Clone(plan.Source.Archive.Members)
	for _, script := range plan.Source.Archive.Scripts {
		members = append(members, nativeUpdateMember{Path: "var/lib/dpkg/info/" + plan.PackageName + "." + script.Name, Kind: "file", Mode: 0755, Size: script.Size, SHA256: script.SHA256})
	}
	seen := make(map[string]bool, len(members))
	for i, m := range members {
		seen[m.Path] = true
		if m.Path == qualificationPackageCLIPath && plan.historical != nil {
			// The held fence accounts for the only approved pre-dispatch chmod.
			fence := plan.historical
			if fence.original.SHA256 != m.SHA256 || int64(fence.original.Identity.Mode&07777) != m.Mode || fence.fenced.Identity.Mode != fence.original.Identity.Mode&^0111 {
				return nil, errors.New("historical Debian predecessor differs from the original executable fence")
			}
			members[i].Mode = int64(fence.fenced.Identity.Mode & 07777)
		}
	}
	addParent := func(name string) {
		if !seen[name] {
			members = append(members, nativeUpdateMember{Path: name, Kind: "parent"})
			seen[name] = true
		}
	}
	for _, m := range members {
		for dir := filepath.Dir(m.Path); dir != "."; dir = filepath.Dir(dir) {
			addParent(dir)
		}
	}
	for _, m := range plan.Candidate.Archive.Members {
		for _, dir := range nativeDEBSharedParents {
			if m.Path == dir || strings.HasPrefix(m.Path, dir+"/") {
				addParent(dir)
			}
		}
	}
	addParent(".")
	return members, nil
}

// The archive parser handles its root tar header separately. Bind that same
// directory by descriptor without passing a noncanonical operand to an LSM.
func nativeHistoricalDEBRoot(ctx context.Context, path string) (_ debInstallObject, result error) {
	var empty debInstallObject
	root, err := os.OpenRoot(path)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	held, err := root.Open(".")
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, held.Close()) }()
	before, err := debFinishFileGeneration(held)
	if err != nil || before.UID != 0 || before.GID != 0 || before.Mode&0022 != 0 {
		return empty, errors.Join(errors.New("historical Debian shared root is unsafe"), err)
	}
	attrs, err := debInstallSharedDirectoryAttributes(ctx, held, func(label []byte) error { return attestNativeDefaultSELinuxLabel(ctx, path, label) })
	if err != nil {
		return empty, err
	}
	after, err := debFinishFileGeneration(held)
	if err != nil || after != before {
		return empty, errors.Join(errors.New("historical Debian shared root changed"), err)
	}
	return debInstallObject{Generation: before, AttributesSHA256: attrs}, nil
}

func (p *nativeHistoricalDEBPredecessor) observe(ctx context.Context, root string, sharedOnly bool) (map[string]debInstallObject, error) {
	return observeNativeUpdateDEBMembers(ctx, root, p.members, sharedOnly)
}

func observeNativeUpdateDEBMembers(ctx context.Context, root string, members []nativeUpdateMember, sharedOnly bool) (map[string]debInstallObject, error) {
	objects := make(map[string]debInstallObject)
	for _, m := range members {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if sharedOnly && !nativeHistoricalDEBShared(m) {
			continue
		}
		var obj debInstallObject
		var err error
		if m.Path == "." {
			obj, err = nativeHistoricalDEBRoot(ctx, root)
		} else {
			obj, err = debInstallObjectAt(ctx, filepath.Join(root, m.Path), m)
		}
		if err != nil {
			return nil, fmt.Errorf("observe Debian package generation at %q: %w", m.Path, err)
		}
		objects[m.Path] = obj
	}
	return objects, nil
}

func (p *nativeHistoricalDEBPredecessor) revalidate(ctx context.Context, root string, sharedOnly bool) error {
	current, err := p.observe(ctx, root, sharedOnly)
	if err != nil {
		return err
	}
	return p.compare(current, sharedOnly)
}

func (p *nativeHistoricalDEBPredecessor) compare(current map[string]debInstallObject, sharedOnly bool) error {
	if len(p.original) != len(p.members) {
		return errors.New("historical Debian predecessor inventory is incomplete")
	}
	count := 0
	for _, m := range p.members {
		if sharedOnly && !nativeHistoricalDEBShared(m) {
			continue
		}
		count++
		before, known := p.original[m.Path]
		after, found := current[m.Path]
		if !known || !found || before != after {
			return fmt.Errorf("historical Debian predecessor generation changed at %q", m.Path)
		}
	}
	if len(current) != count {
		return errors.New("historical Debian predecessor contains unexpected objects")
	}
	return nil
}

func (p *nativeHistoricalDEBPredecessor) attestHook(ctx context.Context, manager apkNativeProcess, phase string) error {
	if phase != "pre-install" && phase != "post-install" {
		return errors.New("unexpected historical Debian predecessor callback")
	}
	if err := p.backend.attestManagerLock(manager.PID); err != nil {
		return err
	}
	if c := p.candidate; c != nil && phase == "post-install" {
		if c.postinstall != nil {
			return errors.New("duplicate Debian candidate postinstall generation")
		}
		objects, err := c.observe(ctx, "/")
		if err != nil {
			return err
		}
		if err := p.verifyCandidateParents(objects); err != nil {
			return err
		}
		if err := p.backend.attestManagerLock(manager.PID); err != nil {
			return err
		}
		c.manager, c.postinstall = manager, objects
		return nil
	}
	if err := p.revalidate(ctx, "/", phase == "post-install"); err != nil {
		return err
	}
	return p.backend.attestManagerLock(manager.PID)
}

func (h *nativeUpdateHandoff) holdHistoricalDEBPredecessor(ctx context.Context, snapshot *os.File) (_ *nativeHistoricalDEBPredecessor, result error) {
	members, err := nativeHistoricalDEBMembers(h.plan)
	if err != nil {
		return nil, err
	}
	if snapshot == nil || h.debArchiveOperand != fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), snapshot.Fd()) || h.plan.Source.Artifact.SHA256 != h.execution.SourceArtifactSHA256 || h.plan.Candidate.Artifact.SHA256 != h.execution.CandidateArtifactSHA256 {
		return nil, errors.New("Debian predecessor lacks the approved source and sealed candidate operand")
	}
	if err := verifyDEBInstallSnapshot(ctx, snapshot, h.plan.Candidate.Artifact); err != nil {
		return nil, err
	}
	backend, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, backend.close())
		}
	}()
	candidate, err := nativeUpdateDEBCandidateFor(h.plan)
	if err != nil {
		return nil, err
	}
	p := &nativeHistoricalDEBPredecessor{backend: backend, members: members, candidate: candidate}
	err = backend.withLease(ctx, backend.origin, func() error {
		p.original, err = p.observe(ctx, "/", false)
		if err != nil {
			return err
		}
		payload, scripts, metadata, err := captureNativeUpdatePayloadInputs(ctx, nativeObservationInputsForUpdate(h.plan), false)
		if err != nil {
			return err
		}
		authorized := h.execution.Original
		if payload != authorized.SourcePayloadSHA256 || scripts != authorized.NativeScriptsSHA256 || metadata != authorized.PayloadMetadataSHA256 {
			return errors.New("historical Debian predecessor differs from the approved payload, scripts or ancestry")
		}
		return h.monitor.Revalidate(ctx)
	})
	if err != nil {
		return nil, err
	}
	return p, nil
}
