//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

// AttestRuntimeRetirementBeforeNativeErase is the final non-payload boundary
// in prerm. A later postrm may run without the CLI, so it must never inherit
// unresolved generated files. This check grants no deletion authority over
// package payload or directory contents; the native manager retains its own
// package integrity and payload removal responsibilities.
func AttestRuntimeRetirementBeforeNativeErase() error {
	if err := attestSSHPolicyRemovalComplete(); err != nil {
		return err
	}
	if err := AttestRuntimeSocketAbsentForPackageRemoval(); err != nil {
		return err
	}
	if err := RequireRemovalTombstone(); err != nil {
		return err
	}
	if err := preflightHostRemovalMountBoundaries(); err != nil {
		return err
	}
	retained, err := retainedOperatorConfigurationPaths(operatorRetentionRecordsPath)
	if err != nil {
		return err
	}
	history, err := currentDebPrermHistory()
	if err != nil {
		return err
	}
	for _, path := range hostRemovalMountRoots {
		if err := attestRuntimeRetirementRootWithPayload(path, path, 0, 0, nil, retained, standalonePayloadDigests, history); err != nil {
			return err
		}
	}
	apkLaunchers, err := inspectAPKLauncherRetirement(true)
	if err != nil {
		return err
	}
	if !apkLaunchers {
		if err := preflightPackagedLauncherPaths("/", 0, 0); err != nil {
			return err
		}
	}
	return RequireRemovalTombstone()
}

// The list describes the package skeleton and documented retained operator
// surface, not ownership of its contents.
// Anything else must finish a separately verified retirement before prerm can
// return success. In particular, empty custom directories are not adopted.
func packageRetirementChildren(path string) ([]string, []string) {
	switch path {
	case "/opt/syswarden":
		// The descriptor is native payload, independently bound below before
		// this inventory check can admit it. It is not runtime residue.
		return []string{"bin"}, []string{"signatures.json", filepath.Base(nativeActivationDescriptorPath)}
	case "/opt/syswarden/bin":
		return nil, []string{"syswarden-cli", "syswarden-core", "syswarden-tui"}
	case "/etc/syswarden":
		return []string{"config", "lists", "tls"}, nil
	case "/etc/syswarden/config":
		return []string{"modules"}, nil
	case "/etc/syswarden/config/modules":
		// This documented operator surface is retained, never adopted as
		// package payload. Pristine generated defaults are retired earlier.
		return nil, []string{"99-user.toml"}
	case "/var/lib/syswarden":
		return []string{"ui"}, []string{removalTombstoneName}
	default:
		return nil, nil
	}
}

func attestRuntimeRetirementRoot(path, logicalPath string, uid, gid uint32, afterInventory func()) error {
	return attestRuntimeRetirementRootWithRetention(path, logicalPath, uid, gid, afterInventory, nil)
}

func attestRuntimeRetirementRootWithRetention(path, logicalPath string, uid, gid uint32, afterInventory func(), retained map[string]bool) error {
	return attestRuntimeRetirementRootWithPayload(path, logicalPath, uid, gid, afterInventory, retained, standalonePayloadDigests)
}

func attestRuntimeRetirementRootWithPayload(path, logicalPath string, uid, gid uint32, afterInventory func(), retained map[string]bool, expectedPayload func() (map[string]string, error), history ...*debHistoryPlan) (result error) {
	tree, err := openPinnedSharedRemovalTree(path, uid, gid, uid, sharedRemovalRaceHooks{})
	if err != nil {
		return err
	}
	defer tree.close()
	if tree.absent {
		return nil
	}
	bindings := make(map[string]removalArtifactIdentity)
	var pins removalInventoryPins
	defer func() { result = errors.Join(result, pins.close()) }()
	if err := attestRuntimeRetirementTreeWithRetention(tree, logicalPath, uid, gid, bindings, retained, &pins, history...); err != nil {
		return err
	}
	var payload *retainedDirectorySnapshot
	if _, present := bindings["/"+nativeActivationDescriptorPath]; present {
		if expectedPayload == nil {
			return errors.New("native removal descriptor requires compiled payload bindings")
		}
		expected, err := expectedPayload()
		if err != nil {
			return err
		}
		// The original inventory keeps these inodes allocated through the
		// byte checks and final walk. Its membership selects the obligation.
		var flat *debHistoryOriginal
		if _, ok := bindings[debHistoricalBackup]; ok && len(history) == 1 && history[0] != nil {
			flat = &history[0].Files[7]
		}
		observed, err := inspectBoundPayloadWithHistorical(context.Background(), &pinnedServiceDirectory{root: tree.root}, expected, false, flat)
		if err != nil {
			return err
		}
		payload = &observed
	}
	if afterInventory != nil {
		afterInventory()
	}
	// Repeat the bounded walk so new and missing children are both visible,
	// even when a nested directory keeps the same size and timestamps.
	confirmed := make(map[string]removalArtifactIdentity)
	if err := attestRuntimeRetirementTreeWithRetention(tree, logicalPath, uid, gid, confirmed, retained, nil, history...); err != nil {
		return err
	}
	if !maps.Equal(bindings, confirmed) {
		return fmt.Errorf("package retirement inventory changed before completion: %q", logicalPath)
	}
	current, err := tree.parent.root.Lstat(tree.name)
	identity, identityErr := exactRemovalArtifactIdentity(current)
	if err != nil || identityErr != nil || identity != tree.identity {
		return fmt.Errorf("package retirement root changed before completion: %q", logicalPath)
	}
	if payload != nil {
		return attestBoundPayloadLeaves(tree.root, *payload)
	}
	return nil
}

func attestRuntimeRetirementTreeWithRetention(tree *pinnedSharedRemovalTree, path string, uid, gid uint32, bindings map[string]removalArtifactIdentity, retained map[string]bool, pins *removalInventoryPins, history ...*debHistoryPlan) error {
	bindings[path] = tree.identity
	entries, err := readBoundedSharedRemovalEntries(tree.root)
	if err != nil {
		return err
	}
	directories, payload := packageRetirementChildren(path)
	for _, entry := range entries {
		name := entry.Name()
		candidate := filepath.Join(path, name)
		historicalFlat := candidate == debHistoricalBackup && len(history) == 1 && history[0] != nil
		if historicalFlat {
			holder := &pinnedServiceDirectory{root: tree.root}
			original, err := debHistoryFileAt(holder, name, history[0].Files[7])
			if err != nil {
				return err
			}
			if err := original.Close(); err != nil {
				return err
			}
		}
		if !slices.Contains(directories, name) && !slices.Contains(payload, name) && !isRetainedOperatorConfiguration(candidate, retained) && !historicalFlat {
			if candidate == haRetentionDirectory {
				return fmt.Errorf("unretired HA state remains at %q; preserve the CLI and removal barrier; review exclusive private archival with 'sudo syswarden recover-removal --retain-ha-state' before retrying removal", candidate)
			}
			if inactiveLegacyConfigPath(candidate) {
				return fmt.Errorf("unretired artifact remains at %q; review private archival of this inactive backup with 'sudo syswarden recover-removal --retain-legacy-config' before retrying removal", candidate)
			}
			if operatorRetentionPath(candidate) {
				return fmt.Errorf("unretired artifact remains at %q; review administrator configuration retention with 'sudo syswarden recover-removal --retain-operator-config' before retrying removal", candidate)
			}
			return fmt.Errorf("unretired artifact remains at %q; preserve the CLI and complete verified file retirement before product removal", candidate)
		}
		before, err := tree.root.Lstat(name)
		if err != nil {
			return err
		}
		identity, identityErr := exactRemovalArtifactIdentity(before)
		if identityErr != nil || identity.uid != uid || identity.gid != gid ||
			before.Mode().Perm()&0022 != 0 || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errors.Join(fmt.Errorf("unsafe package retirement entry %q", candidate), identityErr)
		}
		bindings[candidate] = identity
		if err := pins.hold(tree.root, name, identity); err != nil {
			return err
		}
		if isSSHOperatorConfiguration(candidate) && before.Mode().Perm() != 0600 {
			return fmt.Errorf("SSH operator configuration requires private permissions: %q", candidate)
		}
		if isRetainedOperatorConfiguration(candidate, retained) &&
			before.Mode().Perm() != 0600 && before.Mode().Perm() != 0640 {
			return fmt.Errorf("retained operator configuration has unsafe permissions: %q", candidate)
		}
		if slices.Contains(directories, name) {
			if !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("package retirement directory is not a real directory: %q", candidate)
			}
			child, err := tree.root.OpenRoot(name)
			if err != nil {
				return err
			}
			opened, openedErr := child.Stat(".")
			openedIdentity, openedIdentityErr := exactRemovalArtifactIdentity(opened)
			if openedErr != nil || openedIdentityErr != nil || openedIdentity != identity {
				_ = child.Close()
				return fmt.Errorf("package retirement directory changed while opening: %q", candidate)
			}
			// The parent descriptor is borrowed only for this recursive check.
			nested := &pinnedSharedRemovalTree{parent: &pinnedServiceDirectory{root: tree.root}, root: child, name: name, identity: identity}
			err = attestRuntimeRetirementTreeWithRetention(nested, candidate, uid, gid, bindings, retained, pins, history...)
			closeErr := child.Close()
			if err != nil || closeErr != nil {
				return errors.Join(err, closeErr)
			}
		} else if !before.Mode().IsRegular() || identity.nlink != 1 {
			return fmt.Errorf("package retirement payload entry is not an exclusive regular file: %q", candidate)
		}
		current, err := tree.root.Lstat(name)
		currentIdentity, currentIdentityErr := exactRemovalArtifactIdentity(current)
		if err != nil || currentIdentityErr != nil || currentIdentity != identity {
			return fmt.Errorf("package retirement entry changed while inspecting: %q", candidate)
		}
	}
	confirmed, err := readBoundedSharedRemovalEntries(tree.root)
	if err != nil {
		return err
	}
	names := func(items []os.DirEntry) []string {
		result := make([]string, len(items))
		for index, item := range items {
			result[index] = item.Name()
		}
		slices.Sort(result)
		return result
	}
	if !slices.Equal(names(entries), names(confirmed)) {
		return fmt.Errorf("package retirement inventory changed: %q", path)
	}
	opened, openedErr := tree.root.Stat(".")
	named, namedErr := tree.parent.root.Lstat(tree.name)
	openedIdentity, openedIdentityErr := exactRemovalArtifactIdentity(opened)
	namedIdentity, namedIdentityErr := exactRemovalArtifactIdentity(named)
	if openedErr != nil || namedErr != nil || openedIdentityErr != nil || namedIdentityErr != nil ||
		openedIdentity != tree.identity || namedIdentity != tree.identity {
		return fmt.Errorf("package retirement root changed during inspection: %q", path)
	}
	return nil
}
