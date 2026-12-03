//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"syscall"
)

// Dpkg's postrm upgrade hook runs after replacement, while the old identical
// package drop-in remains at its sole .dpkg-tmp link. Retain the original inode
// before native dispatch; a name or equal bytes alone never authorizes it.
type nativeUpdateUnitCustody struct {
	host             string
	root             *os.Root
	rootIdentity     os.FileInfo
	files            map[string]*os.File
	original         map[string]os.FileInfo
	parts            map[string]nativeUpdateUnitPart
	parents          map[string]os.FileInfo
	closed           bool
	postInvokeSource bool
}

func holdNativeUpdateUnitCustodyAt(ctx context.Context, host string, plan *nativeUpdatePreparation) (_ *nativeUpdateUnitCustody, result error) {
	if plan == nil {
		return nil, errors.New("native unit custody lacks original observation inputs")
	}
	return holdNativePayloadUnitCustodyAt(ctx, host, nativeObservationInputsForUpdate(plan), plan.Original)
}

func holdNativePayloadUnitCustodyAt(ctx context.Context, host string, plan *nativePayloadObservationInputs, original nativeUpdateObservation) (_ *nativeUpdateUnitCustody, result error) {
	if ctx == nil || plan == nil {
		return nil, errors.New("native unit custody requires an authenticated preparation")
	}
	if plan.Format != packageFormatDEB || !nativeDEBCooperativeSource(plan.SourceContract) {
		return nil, nil
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		return nil, err
	}
	c := &nativeUpdateUnitCustody{postInvokeSource: plan.SourceContract == nativeUpdateDEBPostInvokeSource, host: host, root: root, files: map[string]*os.File{}, original: map[string]os.FileInfo{}, parts: map[string]nativeUpdateUnitPart{}, parents: map[string]os.FileInfo{}}
	defer func() {
		if result != nil {
			result = errors.Join(result, c.Close())
		}
	}()
	c.rootIdentity, err = root.Stat(".")
	if err != nil {
		return nil, err
	}
	reader := c.reader()
	for _, definition := range original.ServiceDefinitions {
		for _, part := range definition.Parts {
			if !part.PackageReplacement {
				continue
			}
			if !nativeUpdateIdenticalUnitReplacementInputs(plan, definition.Unit, part.Path) {
				return nil, errors.New("native unit original replacement contract changed")
			}
			if _, exists := c.files[part.Path]; exists {
				return nil, errors.New("native unit original replacement is duplicated")
			}
			info, parent, err := reader.entry(strings.TrimPrefix(part.Path, "/"))
			if err != nil {
				return nil, err
			}
			file, openErr := parent.OpenFile(path.Base(part.Path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			closeErr := parent.Close()
			if openErr != nil || closeErr != nil {
				if file != nil {
					closeErr = errors.Join(closeErr, file.Close())
				}
				return nil, errors.Join(openErr, closeErr)
			}
			c.files[part.Path] = file
			c.original[part.Path] = info
			c.parts[part.Path] = part
			raw, identity, err := nativeUpdateUnitHeldBytes(file)
			if err != nil || !sameWireGuardDefinitionIdentity(info, identity) || apkTransitionDigest(raw) != part.SHA256 || nativeUpdateUnitNormalizedIdentity(identity) != part.Identity {
				return nil, errors.Join(errors.New("native unit original descriptor differs from reviewed bytes"), err)
			}
			for _, suffix := range []string{".dpkg-new", ".dpkg-old", ".dpkg-tmp"} {
				if err := reader.absent(strings.TrimPrefix(part.Path, "/") + suffix); err != nil {
					return nil, err
				}
			}
		}
	}
	for name, proof := range reader.proofs {
		if proof.identity != nil && proof.identity.IsDir() {
			c.parents[name] = proof.identity
		}
	}
	if err := c.validateParents(ctx); err != nil {
		return nil, err
	}
	return c, ctx.Err()
}
func (c *nativeUpdateUnitCustody) reader() *nativeOpenRCRead {
	return &nativeOpenRCRead{host: nativeOpenRCObserver{root: c.host, uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}, root: c.root, proofs: map[string]nativeOpenRCProof{}} // #nosec G115 -- Linux get{euid,egid} returns kernel uint32 identities; this file is Linux-only.
}
func (c *nativeUpdateUnitCustody) Close() error {
	if c == nil || c.closed {
		return nil
	}
	c.closed = true
	var result error
	for _, file := range c.files {
		result = errors.Join(result, file.Close())
	}
	if c.root != nil {
		result = errors.Join(result, c.root.Close())
	}
	return result
}
func nativeUpdateUnitNormalizedIdentity(info os.FileInfo) apkTransitionIdentity {
	id := apkTransitionStat(info.Sys().(*syscall.Stat_t))
	id.Device = 0
	id.Inode = 0
	id.ModifiedSec = 0
	id.ModifiedNS = 0
	id.ChangedSec = 0
	id.ChangedNS = 0
	return id
}
func nativeUpdateUnitHeldBytes(file *os.File) ([]byte, os.FileInfo, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0644 || int64(st.Uid) != int64(os.Geteuid()) || int64(st.Gid) != int64(os.Getegid()) || info.Size() <= 0 || info.Size() > 1<<20 {
		return nil, nil, errors.New("native unit held descriptor is unsafe")
	}
	raw, err := io.ReadAll(io.NewSectionReader(file, 0, info.Size()+1))
	after, e := file.Stat()
	if err != nil || e != nil || len(raw) != int(info.Size()) || !sameWireGuardDefinitionIdentity(info, after) {
		return nil, nil, errors.New("native unit held bytes changed")
	}
	return raw, info, nil
}
func (c *nativeUpdateUnitCustody) validateParents(ctx context.Context) error {
	if c == nil || c.closed || ctx == nil {
		return errors.New("native unit descriptor custody is closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	named, err := os.Lstat(c.host)
	opened, e := c.root.Stat(".")
	if err != nil || e != nil || nativeUpdateStableDirectoryIdentity(named) != nativeUpdateStableDirectoryIdentity(c.rootIdentity) || nativeUpdateStableDirectoryIdentity(opened) != nativeUpdateStableDirectoryIdentity(c.rootIdentity) {
		return errors.New("native unit root ancestry changed")
	}
	reader := c.reader()
	for name, original := range c.parents {
		info, parent, err := reader.entry(strings.TrimSuffix(name, "/"))
		if err != nil {
			return err
		}
		closeErr := parent.Close()
		if closeErr != nil || !info.IsDir() || nativeUpdateStableDirectoryIdentity(info) != nativeUpdateStableDirectoryIdentity(original) {
			return errors.Join(errors.New("native unit parent ancestry changed"), closeErr)
		}
	}
	return ctx.Err()
}
func (c *nativeUpdateUnitCustody) normalize(ctx context.Context, phase string, acknowledged int, current nativeUpdateObservation) (nativeUpdateObservation, error) {
	return c.normalizeUsing(ctx, phase, acknowledged, current, nil)
}

func (c *nativeUpdateUnitCustody) normalizeUsing(ctx context.Context, phase string, acknowledged int, current nativeUpdateObservation, beforeFinalCheck func() error) (_ nativeUpdateObservation, failure error) {
	if c == nil {
		return current, nil
	}
	if err := c.validateParents(ctx); err != nil {
		return current, err
	}
	expected, known := map[string]int{"pre-remove": 0, "pre-install": 1, "post-remove": 2, "post-install": 3}[phase]
	if c.postInvokeSource {
		switch phase {
		case "post-remove":
			return current, errors.New("authenticated Debian source has no post-removal hook")
		case "post-install":
			expected = 2
		}
	}
	if !known || acknowledged != expected {
		return current, errors.New("native unit custody has no exact acknowledged lifecycle phase")
	}
	window := phase == "post-remove" && acknowledged == 2
	if phase == "post-remove" && !window {
		return current, errors.New("native unit backup has no acknowledged pre-install phase")
	}
	reader := c.reader()
	allowed := map[string]bool{}
	phaseOriginals := map[string]os.FileInfo{}
	candidates := map[string]*os.File{}
	defer func() {
		for _, file := range candidates {
			failure = errors.Join(failure, file.Close())
		}
	}()
	memberships := map[string][]string{}
	for name, file := range c.files {
		raw, held, err := nativeUpdateUnitHeldBytes(file)
		if err != nil {
			return current, err
		}
		phaseOriginals[name] = held
		original := apkTransitionStat(c.original[name].Sys().(*syscall.Stat_t))
		actual := apkTransitionStat(held.Sys().(*syscall.Stat_t))
		normalized := actual
		normalized.ChangedSec = original.ChangedSec
		normalized.ChangedNS = original.ChangedNS
		if phase == "post-install" {
			normalized.Links = original.Links
		}
		if normalized != original || apkTransitionDigest(raw) != c.parts[name].SHA256 {
			return current, errors.New("native unit original descriptor changed beyond native link retirement")
		}
		for _, suffix := range []string{".dpkg-new", ".dpkg-old"} {
			if err := reader.absent(strings.TrimPrefix(name, "/") + suffix); err != nil {
				return current, err
			}
		}
		if window {
			info, parent, err := reader.entry(strings.TrimPrefix(name, "/") + ".dpkg-tmp")
			if err != nil {
				return current, err
			}
			closeErr := parent.Close()
			if closeErr != nil || actual.Links != 1 || !sameWireGuardDefinitionIdentity(info, held) {
				return current, errors.Join(errors.New("native unit backup is not its held original inode"), closeErr)
			}
			relative := strings.TrimPrefix(name, "/")
			first, directory, err := reader.entry(relative)
			if err != nil {
				return current, err
			}
			candidate, openErr := directory.OpenFile(path.Base(name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			closeErr = directory.Close()
			if candidate != nil {
				candidates[name] = candidate
			}
			if openErr != nil || closeErr != nil {
				return current, errors.Join(openErr, closeErr)
			}
			opened, err := candidate.Stat()
			if err != nil || !sameWireGuardDefinitionIdentity(opened, first) {
				return current, errors.New("native unit candidate changed while pinning")
			}
			raw, err := reader.file(relative, 1<<20)
			if err != nil {
				return current, err
			}
			canonical := reader.proofs[strings.TrimPrefix(name, "/")].identity
			if canonical == nil || !sameWireGuardDefinitionIdentity(canonical, opened) || os.SameFile(canonical, held) || apkTransitionDigest(raw) != c.parts[name].SHA256 || nativeUpdateUnitNormalizedIdentity(canonical) != c.parts[name].Identity {
				return current, errors.New("native unit canonical replacement differs from authenticated identical payload")
			}
			allowed[name+".dpkg-tmp"] = true
		} else {
			if err := reader.absent(strings.TrimPrefix(name, "/") + ".dpkg-tmp"); err != nil {
				return current, err
			}
			if phase == "post-install" {
				if actual.Links != 0 {
					return current, errors.New("native unit original backup remains linked after post-install")
				}
			} else if actual != original {
				return current, errors.New("native unit original changed before replacement window")
			}
		}
	}
	// Copy only the compared records. The original approved observation and its
	// directory member arrays remain immutable for every later phase.
	current.ServiceDefinitions = append([]nativeUpdateUnitDefinition(nil), current.ServiceDefinitions...)
	used := map[string]bool{}
	for i, definition := range current.ServiceDefinitions {
		definition.Directories = append([]nativeUpdateUnitDirectory(nil), definition.Directories...)
		for j, directory := range definition.Directories {
			entries, err := reader.entries(strings.TrimPrefix(directory.Path, "/"))
			if err != nil {
				return current, err
			}
			var names []string
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			slices.Sort(names)
			memberships[directory.Path] = append([]string(nil), names...)
			if !reflect.DeepEqual(names, directory.Members) {
				return current, errors.New("native unit members changed during backup proof")
			}
			var normalized []string
			for _, member := range names {
				full := path.Join(directory.Path, member)
				if allowed[full] {
					used[full] = true
					continue
				}
				normalized = append(normalized, member)
			}
			directory.Members = normalized
			definition.Directories[j] = directory
		}
		current.ServiceDefinitions[i] = definition
	}
	if len(used) != len(allowed) {
		return current, errors.New("native unit backup has no matching reviewed directory")
	}
	if beforeFinalCheck != nil {
		if err := beforeFinalCheck(); err != nil {
			return current, err
		}
	}
	if err := c.validateParents(ctx); err != nil {
		return current, err
	}
	for name, file := range c.files {
		raw, heldNow, heldErr := nativeUpdateUnitHeldBytes(file)
		if heldErr != nil || !sameWireGuardDefinitionIdentity(heldNow, phaseOriginals[name]) || apkTransitionDigest(raw) != c.parts[name].SHA256 {
			return current, errors.New("native unit held inode changed during phase proof")
		}
		if window {
			canonical, parent, err := reader.entry(strings.TrimPrefix(name, "/"))
			if err != nil {
				return current, err
			}
			closeErr := parent.Close()
			currentBytes, pinned, readErr := nativeUpdateUnitHeldBytes(candidates[name])
			if closeErr != nil || readErr != nil || !sameWireGuardDefinitionIdentity(canonical, pinned) || !sameWireGuardDefinitionIdentity(canonical, reader.proofs[strings.TrimPrefix(name, "/")].identity) || apkTransitionDigest(currentBytes) != c.parts[name].SHA256 {
				return current, errors.New("native unit candidate changed during phase proof")
			}

			info, parent, err := reader.entry(strings.TrimPrefix(name, "/") + ".dpkg-tmp")
			if err != nil {
				return current, err
			}
			closeErr = parent.Close()
			held, statErr := file.Stat()
			if closeErr != nil || statErr != nil || !sameWireGuardDefinitionIdentity(info, held) {
				return current, errors.New("native unit backup changed before phase admission")
			}
		}
	}
	for name, expected := range memberships {
		entries, err := reader.entries(strings.TrimPrefix(name, "/"))
		if err != nil {
			return current, err
		}
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		slices.Sort(names)
		if !reflect.DeepEqual(names, expected) {
			return current, errors.New("native unit directory membership changed before phase admission")
		}
	}
	if err := c.validateParents(ctx); err != nil {
		return current, err
	}
	return current, ctx.Err()
}
