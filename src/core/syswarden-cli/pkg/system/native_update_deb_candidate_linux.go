//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// This is an in-process comparison of two observations of the upgraded package.
// A closed historical execution alone cannot reconstruct either observation.
type nativeUpdateDEBCandidateGeneration struct {
	name        string
	version     string
	archive     nativeUpdateArchive
	members     []nativeUpdateMember
	manager     apkNativeProcess
	postinstall map[string]debInstallObject
}

func nativeUpdateDEBCandidateFor(plan *nativeUpdatePreparation) (*nativeUpdateDEBCandidateGeneration, error) {
	if !nativeUpdateHistoricalDEBRelations(plan) || !plan.Candidate.Archive.debPostInvoke {
		return nil, nil
	}
	archive := plan.Candidate.Archive
	members, err := debInstallMembers(archive, plan.PackageName)
	if err != nil {
		return nil, err
	}
	members = append(members, nativeUpdateMember{Path: ".", Kind: "parent"})
	return &nativeUpdateDEBCandidateGeneration{name: plan.PackageName, version: plan.Candidate.Version, archive: archive, members: members}, nil
}

func (c *nativeUpdateDEBCandidateGeneration) observe(ctx context.Context, host string) (_ map[string]debInstallObject, result error) {
	objects, err := observeNativeUpdateDEBMembers(ctx, host, c.members, false)
	if err != nil {
		return nil, err
	}
	// Omission from the signed archive alone cannot prove absence from dpkg's
	// installed script directory. Reuse the descriptor-bound absence proof.
	root, err := os.OpenRoot(host)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: host, uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
	if _, err := nativeDEBInstalledScriptProof(reader, c.name, c.archive.Scripts, []string{"postrm"}); err != nil {
		return nil, err
	}
	return objects, ctx.Err()
}

func (p *nativeHistoricalDEBPredecessor) verifyCandidateParents(objects map[string]debInstallObject) error {
	shared := make(map[string]debInstallObject)
	for _, m := range p.members {
		if nativeHistoricalDEBShared(m) {
			if obj, found := objects[m.Path]; found {
				shared[m.Path] = obj
			}
		}
	}
	return p.compare(shared, true)
}

func (c *nativeUpdateDEBCandidateGeneration) verifyCurrent(objects map[string]debInstallObject) error {
	if len(c.members) == 0 || len(c.postinstall) != len(c.members) || len(objects) != len(c.members) {
		return errors.New("Debian candidate generation inventory differs from postinstall")
	}
	for _, m := range c.members {
		previous, found := c.postinstall[m.Path]
		current, named := objects[m.Path]
		if !found || !named || current != previous {
			return fmt.Errorf("Debian candidate generation differs from postinstall at %q", m.Path)
		}
	}
	return nil
}

// The caller has waited for this exact child and retained its exit code. A
// subsequent writer can prevent this comparison without changing that exit.
func (p *nativeHistoricalDEBPredecessor) verifyCandidateExit(ctx context.Context, native apkNativeProcess, pid int) error {
	if p == nil || p.candidate == nil {
		return nil
	}
	c := p.candidate
	if pid <= 1 || native.PID != pid || c.manager != native || len(c.postinstall) == 0 {
		return errors.New("Debian candidate generation lacks the postinstall from the original manager")
	}
	entered := false
	err := p.backend.withLease(ctx, p.backend.origin, func() error {
		entered = true
		if err := nativeUpdateDEBSelectedRegistration(ctx, c.name, c.version, nativeUpdateReadCommand); err != nil {
			return err
		}
		listed, err := nativeUpdateReadCommand(ctx, "/usr/bin/dpkg-query", "--listfiles", c.name)
		if err != nil {
			return err
		}
		if err := validateNativeRepairInstalledPaths(listed, c.archive); err != nil {
			return err
		}
		objects, err := c.observe(ctx, "/")
		if err != nil {
			return err
		}
		if err := p.verifyCandidateParents(objects); err != nil {
			return err
		}
		return c.verifyCurrent(objects)
	})
	if !entered && (errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES)) {
		return fmt.Errorf("original Debian manager exited successfully but its backend lock could not be reacquired: %w", err)
	}
	if err != nil {
		return fmt.Errorf("verify Debian candidate generation after original manager exit: %w", err)
	}
	return nil
}
