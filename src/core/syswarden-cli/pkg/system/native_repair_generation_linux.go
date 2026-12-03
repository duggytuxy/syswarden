//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"

	"syswarden-cli/config"
)

// Only the original coordinator can attest the callback and child exit.
// Recovery may consume a durable result, but cannot create a missing exit.
type debRepairGeneration struct {
	backend   *debFinishBackend
	signed    nativeUpdateArtifactRecord
	inventory nativeUpdateDEBCandidateGeneration
	before    map[string]debInstallObject
	post      *config.DEBRepairGenerationReceipt
}

func openDEBRepairGeneration(ctx context.Context, source nativeRepairSource) (_ *debRepairGeneration, result error) {
	artifact := source.Origin.Artifact
	if !artifact.Archive.debPostInvoke || source.DEBRemovalPolicy == "" {
		return nil, errors.New("Debian repair generation requires the authenticated three-script profile")
	}
	items, err := debInstallMembers(artifact.Archive, source.PackageName)
	if err != nil {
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
	g := &debRepairGeneration{backend: backend, signed: artifact, inventory: nativeUpdateDEBCandidateGeneration{name: source.PackageName, version: artifact.Version, archive: artifact.Archive, members: append(items, nativeUpdateMember{Path: ".", Kind: "parent"})}}
	err = backend.withLease(ctx, backend.origin, func() error {
		g.before, err = g.inventory.observe(ctx, "/")
		return err
	})
	if err != nil {
		return nil, err
	}
	return g, nil
}

func attestReinstalledDEBMembers(members []nativeUpdateMember, before, after map[string]debInstallObject) error {
	if len(members) == 0 || len(members) != len(before) || len(before) != len(after) {
		return errors.New("Debian repair signed inventory is incomplete")
	}
	for _, member := range members {
		a, ok := before[member.Path]
		b, found := after[member.Path]
		if !ok || !found {
			return fmt.Errorf("Debian repair lacks the original or replacement object at %q", member.Path)
		}
		switch member.Kind {
		case "file", "symlink":
			if a.Generation == b.Generation {
				return fmt.Errorf("Debian repair did not replace the original member at %q", member.Path)
			}
		case "directory", "parent":
			if a != b {
				return fmt.Errorf("Debian repair changed the directory at %q", member.Path)
			}
		default:
			return errors.New("unexpected Debian repair member kind")
		}
	}
	return nil
}

func debRepairedReceipt(backend debFinishDatabaseOrigin, objects map[string]debInstallObject, archive string) (*config.DEBRepairGenerationReceipt, error) {
	cli, exists := objects[qualificationPackageCLIPath]
	if !exists || !validSHA256(cli.SHA256) || !validSHA256(archive) {
		return nil, errors.New("Debian repair receipt lacks the original installed CLI or archive")
	}
	identity, err := apkExecutionJSON(cli.Generation)
	if err != nil {
		return nil, err
	}
	raw, err := apkExecutionJSON(struct {
		Backend debFinishDatabaseOrigin     `json:"backend"`
		Objects map[string]debInstallObject `json:"installed_objects"`
	}{backend, objects})
	if err != nil {
		return nil, err
	}
	return &config.DEBRepairGenerationReceipt{ArchiveSHA256: archive, InventorySHA256: apkTransitionDigest(raw), CLIGenerationSHA256: apkTransitionDigest(identity)}, nil
}

func (g *debRepairGeneration) observeCallback(ctx context.Context, manager apkNativeProcess, phase string) (*config.DEBRepairGenerationReceipt, error) {
	if g == nil {
		return nil, nil
	}
	if err := g.backend.attestManagerLock(manager.PID); err != nil {
		return nil, err
	}
	current, err := g.inventory.observe(ctx, "/")
	if err != nil {
		return nil, err
	}
	if phase != "post-install" {
		if !maps.Equal(g.before, current) {
			return nil, errors.New("Debian repair predecessor changed before unpack")
		}
		return nil, g.backend.attestManagerLock(manager.PID)
	}
	if g.post != nil {
		return nil, errors.New("duplicate Debian repair postinstall generation")
	}
	if err := attestReinstalledDEBMembers(g.inventory.members, g.before, current); err != nil {
		return nil, err
	}
	if err := g.backend.attestManagerLock(manager.PID); err != nil {
		return nil, err
	}
	g.inventory.manager, g.inventory.postinstall = manager, current
	g.post, err = debRepairedReceipt(g.backend.origin, current, g.signed.Artifact.SHA256)
	return g.post, err
}

func (g *debRepairGeneration) confirmExit(ctx context.Context, native apkNativeProcess, state *os.ProcessState, digest string) (*config.DEBRepairGenerationReceipt, error) {
	if g == nil {
		return nil, nil
	}
	if state == nil || !state.Success() || state.Pid() != native.PID || native != g.inventory.manager || g.post == nil {
		return nil, errors.New("Debian repair receipt requires its original postinstall and successful child exit")
	}
	err := g.backend.withLease(ctx, g.backend.origin, func() error {
		if err := debInstallRegistration(ctx, g.inventory.name, "installed", g.inventory.archive.identity.version); err != nil {
			return err
		}
		list, err := nativeUpdateReadCommand(ctx, "/usr/bin/dpkg-query", "--listfiles", g.inventory.name)
		if err != nil {
			return err
		}
		if err = validateNativeRepairInstalledPaths(list, g.inventory.archive); err != nil {
			return err
		}
		now, err := g.inventory.observe(ctx, "/")
		if err != nil {
			return err
		}
		if err := g.inventory.verifyCurrent(now); err != nil {
			return err
		}
		return publishDEBRepairIndex(digest, g.inventory.name, g.post.CLIGenerationSHA256)
	})
	if err != nil {
		return nil, err
	}
	return g.post, nil
}
