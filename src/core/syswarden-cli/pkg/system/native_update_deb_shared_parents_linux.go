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

	"golang.org/x/sys/unix"
)

// Keep this list identical to syswarden_deb_shared_parents in the two DEB
// maintainer scripts. The archive parser treats the root tar header separately.
var nativeDEBSharedParents = []string{
	"etc", "etc/dpkg", "etc/dpkg/dpkg.cfg.d", "opt", "usr", "usr/lib", "usr/lib/systemd",
	"usr/lib/systemd/system", "usr/lib/systemd/system/syswarden-core.service.d",
	"usr/lib/systemd/system/syswarden-firewall.service.d", "usr/local", "usr/local/bin",
	"usr/share", "usr/share/bash-completion", "usr/share/bash-completion/completions", "usr/share/doc",
}

// Only the directory header leaves the dpkg inventory. A retained file or link
// common to both signed packages must still require the exact original parent.
func nativeDEBOmittedParents(format string, source, candidate nativeUpdateArchive) ([]nativeUpdateMember, error) {
	if format != packageFormatDEB {
		return nil, nil
	}
	var omitted []nativeUpdateMember
	for _, member := range source.Members {
		if !slices.Contains(nativeDEBSharedParents, member.Path) {
			continue
		}
		if _, found := nativeUpdateArchiveMember(candidate, member.Path); found {
			continue
		}
		if member.Kind != "directory" || member.Mode != 0755 || member.Size != 0 || member.Target != "" || member.SHA256 != apkTransitionDigest(nil) {
			return nil, errors.New("native update refuses a changed shared DEB directory declaration")
		}
		commonLeaf := false
		for _, child := range candidate.Members {
			if (child.Kind == "file" || child.Kind == "symlink") && strings.HasPrefix(child.Path, member.Path+"/") {
				old, present := nativeUpdateArchiveMember(source, child.Path)
				if present && old.Kind == child.Kind && old.Mode == child.Mode && old.Target == child.Target {
					commonLeaf = true
					break
				}
			}
		}
		if !commonLeaf {
			return nil, errors.New("native update refuses to release a shared directory without a retained payload leaf")
		}
		omitted = append(omitted, member)
	}
	if len(omitted) != 0 {
		for _, member := range candidate.Members {
			if slices.Contains(nativeDEBSharedParents, member.Path) {
				return nil, errors.New("native update refuses a partially normalized DEB directory inventory")
			}
		}
	}
	return omitted, nil
}

func (m *nativeUpdateMonitor) holdDEBSharedParents(plan *nativeUpdatePreparation, root string) error {
	omitted, err := nativeDEBOmittedParents(plan.Format, plan.Source.Archive, plan.Candidate.Archive)
	if err != nil || len(omitted) == 0 {
		return err
	}
	// A parent can move with its children. Hold the chain even if the
	// original archive only declared some of its directory headers.
	paths := []string{root}
	for _, member := range omitted {
		for relative := member.Path; relative != "."; relative = filepath.Dir(relative) {
			name := filepath.Join(root, relative)
			if slices.Contains(paths, name) {
				break
			}
			paths = append(paths, name)
		}
	}
	slices.Sort(paths)
	m.debSharedParentWatches = make(map[int]bool, len(paths))
	for _, name := range paths {
		d, err := openExistingPinnedServiceDirectory(name)
		if err != nil {
			return err
		}
		m.directories = append(m.directories, d)
		// Follow only this held descriptor. IN_MASK_ADD preserves existing
		// watches on the inode without subscribing to ordinary child writes.
		held := fmt.Sprintf("/proc/self/fd/%d", d.fd)
		wd, err := unix.InotifyAddWatch(m.fd, held, unix.IN_ONLYDIR|unix.IN_MASK_ADD|unix.IN_MOVE_SELF|unix.IN_DELETE_SELF)
		if err != nil {
			return err
		}
		m.debSharedParentWatches[wd] = true
	}
	return nil
}

func nativeDEBSharedRootProof(ctx context.Context, root *os.Root, parents map[string]nativeOpenRCProof, attributes map[string]string) error {
	before, err := root.Stat(".")
	if err != nil || !before.IsDir() || before.Mode().Perm()&0022 != 0 || !serviceFileOwnedByCurrentUser(before) {
		return errors.New("native update cannot bind the filesystem root for the shared directory transition")
	}
	digest, err := nativeUpdatePathAttributes(ctx, root, ".", "/")
	if err != nil {
		return err
	}
	after, err := root.Stat(".")
	if err != nil || !sameWireGuardDefinitionIdentity(before, after) {
		return errors.New("native shared filesystem root changed during observation")
	}
	parents["/"] = nativeOpenRCProof{identity: after}
	attributes["/"] = digest
	return nil
}
