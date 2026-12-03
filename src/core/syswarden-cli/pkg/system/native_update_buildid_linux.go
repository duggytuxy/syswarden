//go:build linux

package system

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
)

const nativeUpdateBuildIDRoot = "usr/lib/.build-id"

type nativeUpdateBuildIDDirectory struct {
	Path             string                `json:"path"`
	Absent           bool                  `json:"absent"`
	MayRetire        bool                  `json:"may_retire"`
	Identity         apkTransitionIdentity `json:"identity"`
	AttributesSHA256 string                `json:"attributes_sha256,omitempty"`
}
type nativeUpdateBuildIDPlan struct {
	Directories []nativeUpdateBuildIDDirectory `json:"directories"`
}

func nativeUpdateBuildIDKind(name string) string {
	if name == nativeUpdateBuildIDRoot {
		return "directory"
	}
	if !strings.HasPrefix(name, nativeUpdateBuildIDRoot+"/") {
		return ""
	}
	tail := strings.TrimPrefix(name, nativeUpdateBuildIDRoot+"/")
	parts := strings.Split(tail, "/")
	hex := func(value string) bool {
		for _, c := range value {
			if c < '0' || c > '9' && c < 'a' || c > 'f' {
				return false
			}
		}
		return true
	}
	if len(parts) < 1 || len(parts) > 2 || len(parts[0]) != 2 || !hex(parts[0]) {
		return ""
	}
	if len(parts) == 1 {
		return "directory"
	}
	if len(parts[1]) == 38 && hex(parts[1]) {
		return "symlink"
	}
	return ""
}
func nativeUpdateBuildIDTarget(target string) bool {
	for _, role := range []string{"syswarden-cli", "syswarden-core", "syswarden-tui"} {
		if target == "../../../../opt/syswarden/bin/"+role {
			return true
		}
	}
	return false
}
func nativeUpdateBuildIDLinks(archive nativeUpdateArchive) map[string]nativeUpdateMember {
	result := map[string]nativeUpdateMember{}
	for _, m := range archive.Members {
		if nativeUpdateBuildIDKind(m.Path) == "symlink" {
			result[m.Path] = m
		}
	}
	return result
}
func nativeUpdateBuildIDDirectories(plan *nativeUpdatePreparation) []string {
	return nativeUpdateBuildIDDirectoriesInputs(nativeObservationInputsForUpdate(plan))
}

func nativeUpdateBuildIDDirectoriesInputs(plan *nativePayloadObservationInputs) []string {
	names := map[string]bool{}
	for _, archive := range []nativeUpdateArchive{plan.Source.Archive, plan.Candidate.Archive} {
		for _, member := range archive.Members {
			if nativeUpdateBuildIDKind(member.Path) != "" {
				names[nativeUpdateBuildIDRoot] = true
				names[path.Dir(member.Path)] = true
				if member.Kind == "directory" {
					names[member.Path] = true
				}
			}
		}
	}
	delete(names, "usr/lib")
	result := make([]string, 0, len(names))
	for name := range names {
		result = append(result, name)
	}
	slices.Sort(result)
	return result
}

func nativeUpdateBuildIDDirectoryIdentity(identity apkTransitionIdentity) apkTransitionIdentity {
	identity.Links = 0
	identity.Size = 0
	identity.ModifiedSec = 0
	identity.ModifiedNS = 0
	identity.ChangedSec = 0
	identity.ChangedNS = 0
	return identity
}
func prepareNativeUpdateBuildIDs(ctx context.Context, plan *nativeUpdatePreparation) (result *nativeUpdateBuildIDPlan, err error) {
	if plan.Format != packageFormatRPM {
		return nil, nil
	}
	names := nativeUpdateBuildIDDirectories(plan)
	if len(names) == 0 {
		return &nativeUpdateBuildIDPlan{}, nil
	}
	if len(names) > 7 {
		return nil, errors.New("RPM build-ID directory scope exceeds three exact runtime images")
	}
	volume, err := rpmRescueObservationDevice(plan.Mode)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
	result = &nativeUpdateBuildIDPlan{}
	oldLinks := nativeUpdateBuildIDLinks(plan.Source.Archive)
	newLinks := nativeUpdateBuildIDLinks(plan.Candidate.Archive)
	for name := range newLinks {
		if _, exists := oldLinks[name]; !exists {
			if _, e := root.Lstat(name); !errors.Is(e, os.ErrNotExist) {
				return nil, errors.New("candidate RPM build-ID link already exists outside authenticated source ownership")
			}
		}
	}
	for _, name := range names {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		record := nativeUpdateBuildIDDirectory{Path: name}
		info, parent, e := reader.entry(name)
		if errors.Is(e, os.ErrNotExist) {
			if _, old := nativeUpdateArchiveMember(plan.Source.Archive, name); old || name == nativeUpdateBuildIDRoot {
				return nil, errors.New("original RPM build-ID directory is missing")
			}
			record.Absent = true
			result.Directories = append(result.Directories, record)
			continue
		}
		if e != nil {
			return nil, e
		}
		st := info.Sys().(*syscall.Stat_t)
		if !info.IsDir() || info.Mode().Perm() != 0755 || st.Uid != 0 || st.Gid != 0 {
			return nil, errors.Join(errors.New("RPM build-ID directory metadata is unreviewed"), parent.Close())
		}
		record.Identity = nativeUpdateBuildIDDirectoryIdentity(apkTransitionStat(st))
		record.Identity.Device, e = rpmRescueObservedDevice(st.Dev, volume)
		if e != nil {
			return nil, errors.Join(e, parent.Close())
		}
		record.AttributesSHA256, e = nativeUpdatePathAttributes(ctx, parent, path.Base(name), "/"+name)
		closeErr := parent.Close()
		if e = errors.Join(e, closeErr); e != nil {
			return nil, e
		}
		_, old := nativeUpdateArchiveMember(plan.Source.Archive, name)
		_, candidate := nativeUpdateArchiveMember(plan.Candidate.Archive, name)
		if old && !candidate && name != nativeUpdateBuildIDRoot {
			sole, e := nativeRPMFileSoleOwner(nativeObservationInputsForUpdate(plan), false, "/"+name)
			if e != nil {
				return nil, e
			}
			if sole {
				directory, e := root.Open(name)
				if e != nil {
					return nil, e
				}
				children, e := directory.Readdirnames(4097)
				closeErr := directory.Close()
				if e != nil && !errors.Is(e, io.EOF) || closeErr != nil || len(children) > 4096 {
					return nil, errors.New("RPM build-ID directory inventory is unavailable")
				}
				record.MayRetire = true
				for _, child := range children {
					if _, owned := oldLinks[name+"/"+child]; !owned {
						record.MayRetire = false
					}
				}
			}
		}
		result.Directories = append(result.Directories, record)
	}
	return result, ctx.Err()
}
func observeNativeUpdateBuildIDs(ctx context.Context, plan *nativeUpdatePreparation, after, final bool) (result string, err error) {
	return observeNativeUpdateBuildIDsInputs(ctx, nativeObservationInputsForUpdate(plan), after, final)
}

func observeNativeUpdateBuildIDsInputs(ctx context.Context, plan *nativePayloadObservationInputs, after, final bool) (result string, err error) {
	if plan.Format != packageFormatRPM {
		if plan.RPMBuildIDs != nil {
			return "", errors.New("non-RPM preparation carries build-ID authority")
		}
		return "", nil
	}
	if plan.RPMBuildIDs == nil {
		return "", errors.New("RPM preparation lacks reviewed build-ID directory custody")
	}
	expected := nativeUpdateBuildIDDirectoriesInputs(plan)
	if len(expected) != len(plan.RPMBuildIDs.Directories) {
		return "", errors.New("RPM build-ID directory proposal is incomplete")
	}
	volume, err := rpmRescueObservationDevice(plan.Mode)
	if err != nil {
		return "", err
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
	excluded := map[string]bool{}
	for index, record := range plan.RPMBuildIDs.Directories {
		if record.Path != expected[index] || nativeUpdateBuildIDKind(record.Path) != "directory" || record.Absent && record.MayRetire {
			return "", errors.New("RPM build-ID directory proposal is noncanonical")
		}
		info, parent, e := reader.entry(record.Path)
		if errors.Is(e, os.ErrNotExist) {
			if !after && record.Absent || after && record.MayRetire {
				excluded[record.Path] = true
				continue
			}
			return "", errors.New("reviewed RPM build-ID directory disappeared")
		}
		if e != nil {
			return "", e
		}
		st := info.Sys().(*syscall.Stat_t)
		attributes, e := nativeUpdatePathAttributes(ctx, parent, path.Base(record.Path), "/"+record.Path)
		closeErr := parent.Close()
		if e = errors.Join(e, closeErr); e != nil {
			return "", e
		}
		if !info.IsDir() || info.Mode().Perm() != 0755 || st.Uid != 0 || st.Gid != 0 {
			return "", errors.New("RPM build-ID directory metadata changed")
		}
		current := nativeUpdateBuildIDDirectoryIdentity(apkTransitionStat(st))
		current.Device, e = rpmRescueObservedDevice(st.Dev, volume)
		if e != nil {
			return "", e
		}
		if record.Absent {
			if !after {
				return "", errors.New("candidate RPM build-ID directory appeared before native dispatch")
			}
			excluded[record.Path] = true
		} else {
			if current != record.Identity || attributes != record.AttributesSHA256 {
				return "", errors.New("original RPM build-ID directory identity or attributes changed")
			}
			if record.MayRetire {
				excluded[record.Path] = true
			}
		}
	}
	oldLinks := nativeUpdateBuildIDLinks(plan.Source.Archive)
	newLinks := nativeUpdateBuildIDLinks(plan.Candidate.Archive)
	for name := range newLinks {
		if _, old := oldLinks[name]; !old && !after {
			if _, e := root.Lstat(name); !errors.Is(e, os.ErrNotExist) {
				return "", errors.New("candidate RPM build-ID link appeared before native dispatch")
			}
		}
	}
	for name := range oldLinks {
		if _, retained := newLinks[name]; !retained && after && final {
			if _, e := root.Lstat(name); !errors.Is(e, os.ErrNotExist) {
				return "", errors.New("obsolete RPM build-ID link remains after native completion")
			}
		}
	}
	type entry struct {
		Path             string
		Identity         apkTransitionIdentity
		ContentSHA256    string
		AttributesSHA256 string
	}
	entries := []entry{}
	count := 0
	if len(expected) == 0 {
		return apkTransitionDigest([]byte("no-package-build-id-tree")), nil
	}
	walkErr := fs.WalkDir(root.FS(), nativeUpdateBuildIDRoot, func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		count++
		if count > 4096 {
			return errors.New("shared RPM build-ID inventory exceeds bound")
		}
		if _, owned := oldLinks[name]; owned {
			return nil
		}
		if _, owned := newLinks[name]; owned {
			return nil
		}
		if excluded[name] {
			return nil
		}
		info, parent, e := reader.entry(name)
		if e != nil {
			return e
		}
		st := info.Sys().(*syscall.Stat_t)
		attributes, e := nativeUpdatePathAttributes(ctx, parent, path.Base(name), "/"+name)
		value := entry{Path: name, Identity: apkTransitionStat(st), AttributesSHA256: attributes}
		if e == nil {
			value.Identity.Device, e = rpmRescueObservedDevice(st.Dev, volume)
		}
		if e == nil {
			switch {
			case info.IsDir():
				value.Identity = nativeUpdateBuildIDDirectoryIdentity(value.Identity)
			case info.Mode()&os.ModeSymlink != 0:
				var target string
				target, e = parent.Readlink(path.Base(name))
				value.ContentSHA256 = apkTransitionDigest([]byte(target))
			default:
				e = errors.New("shared RPM build-ID tree has an unsupported foreign object")
			}
		}
		e = errors.Join(e, parent.Close())
		if e != nil {
			return e
		}
		entries = append(entries, value)
		return nil
	})
	if walkErr != nil {
		return "", walkErr
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), ctx.Err()
}
