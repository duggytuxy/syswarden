//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func nativeUpdateAdmissionMember(archive nativeUpdateArchive) (nativeUpdateMember, bool, error) {
	member, found := nativeUpdateArchiveMember(archive, nativeRemovalAdmissionPath)
	if !found {
		return member, false, nil
	}
	policy := nativeRemovalAdmissionConfiguration
	if archive.debPostInvoke {
		cli, ok := nativeUpdateArchiveMember(archive, qualificationPackageCLIPath)
		if !ok {
			return member, true, errors.New("native post-invoke policy has no authenticated CLI")
		}
		var err error
		policy, err = nativeDEBRemovalFinishPolicy(cli.SHA256)
		if err != nil {
			return member, true, err
		}
	}
	if member.Kind != "file" || member.Mode != 0644 || member.Size != int64(len(policy)) || member.SHA256 != apkTransitionDigest([]byte(policy)) || member.Target != "" {
		return member, true, errors.New("native package admission policy differs from the exact read-only contract")
	}
	return member, true, nil
}

func nativeUpdateAdmissionAddition(plan *nativeUpdatePreparation, member nativeUpdateMember) bool {
	return nativeUpdateAdmissionAdditionInputs(nativeObservationInputsForUpdate(plan), member)
}

func nativeUpdateAdmissionAdditionInputs(plan *nativePayloadObservationInputs, member nativeUpdateMember) bool {
	if plan == nil || plan.Format != packageFormatDEB {
		return false
	}
	_, present, err := nativeUpdateAdmissionMember(plan.Candidate.Archive)
	if err != nil || !present {
		return false
	}
	if member.Path == nativeRemovalAdmissionPath {
		return true
	}
	return member.Kind == "directory" && member.Mode == 0755 && (member.Path == "etc" || member.Path == "etc/dpkg" || member.Path == "etc/dpkg/dpkg.cfg.d")
}

// Only the authenticated package file is represented by the payload witness.
// Every administrator neighbor and the shared directory identity remain in the
// administrator witness. Old plans without this payload keep identical bytes.
func normalizeNativeUpdateAdmissionProofsInputs(plan *nativePayloadObservationInputs, after, during bool, proofs map[string]nativeOpenRCProof) error {
	if plan == nil || plan.Format != packageFormatDEB {
		return nil
	}
	candidateMember, candidate, err := nativeUpdateAdmissionMember(plan.Candidate.Archive)
	if err != nil || !candidate {
		return err
	}
	sourceMember, source, err := nativeUpdateAdmissionMember(plan.Source.Archive)
	if err != nil {
		return err
	}
	expected, expectedMember := source, sourceMember
	if after {
		expected, expectedMember = candidate, candidateMember
	}
	parent := path.Dir(nativeRemovalAdmissionPath)
	if proofs[parent+"/"].identity == nil || !proofs[parent+"/"].identity.IsDir() {
		return errors.New("native admission migration requires an existing protected dpkg policy directory")
	}
	proof, present := proofs[nativeRemovalAdmissionPath]
	if present != expected {
		return errors.New("native admission payload presence differs from the authenticated lifecycle phase")
	}
	validate := func(value nativeOpenRCProof, member nativeUpdateMember) error {
		if value.identity == nil || int64(len(value.content)) != member.Size || apkTransitionDigest([]byte(value.content)) != member.SHA256 || value.identity.Mode() != 0644 {
			return errors.New("native admission payload observation differs")
		}
		st, ok := value.identity.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
			return errors.New("native admission payload metadata differs")
		}
		return nil
	}
	if present {
		if err := validate(proof, expectedMember); err != nil {
			return err
		}
		delete(proofs, nativeRemovalAdmissionPath)
	}
	removed := map[string]bool{path.Base(nativeRemovalAdmissionPath): true}
	for _, suffix := range []string{".dpkg-new", ".dpkg-old", ".dpkg-tmp"} {
		name := nativeRemovalAdmissionPath + suffix
		if value, exists := proofs[name]; exists {
			if !during {
				return errors.New("native admission payload retains native temporary state")
			}
			member := sourceMember
			if suffix == ".dpkg-new" {
				member = candidateMember
			}
			if err := validate(value, member); err != nil {
				return err
			}
			delete(proofs, name)
		}
		removed[path.Base(name)] = true
	}
	membership, exists := proofs[parent+"/membership"]
	if !exists {
		return errors.New("native dpkg policy directory inventory is missing")
	}
	var names []string
	for _, name := range strings.Split(membership.content, "\n") {
		if !removed[name] {
			names = append(names, name)
		}
	}
	membership.content = strings.Join(names, "\n")
	proofs[parent+"/membership"] = membership
	return nil
}

func (m *nativeUpdateMonitor) watchRemovalAdmission(ctx context.Context, plan *nativeUpdatePreparation, upgrading bool) error {
	return m.watchRemovalAdmissionAt(ctx, plan, upgrading, "/")
}

func (m *nativeUpdateMonitor) watchRemovalAdmissionAt(ctx context.Context, plan *nativeUpdatePreparation, upgrading bool, root string) error {
	return m.watchNativePayloadRemovalAdmissionAt(ctx, nativeObservationInputsForUpdate(plan), upgrading, root)
}

func (m *nativeUpdateMonitor) watchNativePayloadRemovalAdmissionAt(ctx context.Context, plan *nativePayloadObservationInputs, upgrading bool, root string) error {
	if ctx == nil || m == nil || m.fd < 0 || plan == nil || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return errors.New("native admission watch custody is incomplete")
	}
	if plan.Format != packageFormatDEB {
		return nil
	}
	_, candidate, err := nativeUpdateAdmissionMember(plan.Candidate.Archive)
	if err != nil || !candidate {
		return err
	}
	_, source, err := nativeUpdateAdmissionMember(plan.Source.Archive)
	if err != nil {
		return err
	}
	if m.nativeEvents == nil {
		m.nativeEvents = map[int]nativeUpdateWatchAllowance{}
	}
	mask := uint32(unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DONT_FOLLOW)
	for _, name := range []string{"etc", "etc/dpkg", "etc/dpkg/dpkg.cfg.d"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		wd, err := unix.InotifyAddWatch(m.fd, filepath.Join(root, name), mask|unix.IN_ONLYDIR)
		if err != nil {
			return err
		}
		if _, exists := m.nativeEvents[wd]; exists {
			return errors.New("native admission watch overlaps another native authority")
		}
		allow := nativeUpdateWatchAllowance{}
		if filter, exists := m.filters[wd]; exists {
			allow.ObservedNames = filter
		}
		if upgrading {
			allow.Metadata = true
			allow.ChildMetadata = map[string]bool{}
			switch name {
			case "etc":
				allow.ChildMetadata["dpkg"] = true
			case "etc/dpkg":
				allow.ChildMetadata["dpkg.cfg.d"] = true
			case "etc/dpkg/dpkg.cfg.d":
				allow.Names = map[string]bool{}
				for _, suffix := range []string{"", ".dpkg-new", ".dpkg-old", ".dpkg-tmp"} {
					allow.Names[path.Base(nativeRemovalAdmissionPath)+suffix] = true
				}
			}
		}
		m.nativeEvents[wd] = allow
	}
	if source || !upgrading {
		wd, err := unix.InotifyAddWatch(m.fd, filepath.Join(root, nativeRemovalAdmissionPath), mask)
		if err != nil {
			return err
		}
		if _, exists := m.nativeEvents[wd]; exists {
			return errors.New("native admission payload watch overlaps another native authority")
		}
		m.nativeEvents[wd] = nativeUpdateWatchAllowance{Metadata: upgrading, Retire: upgrading}
	} else if _, err := os.Lstat(filepath.Join(root, nativeRemovalAdmissionPath)); !errors.Is(err, os.ErrNotExist) {
		return errors.New("native admission migration would replace unowned existing policy")
	}
	return m.Revalidate(ctx)
}
