//go:build linux

package system

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"syswarden-cli/config"

	"golang.org/x/sys/unix"
)

// Retirement requires the original generated file or a literal historical
// template. The user override requires creation provenance even when pristine.
// A familiar filename or a valid TOML document never grants deletion authority.
func RemovePristineDefaultConfigurationForRemoval() error {
	check := func() error {
		if err := RequireRemovalTombstone(); err != nil {
			return err
		}
		if err := preflightHostRemovalMountBoundaries(); err != nil {
			return err
		}
		root, err := os.OpenRoot("/")
		if err != nil {
			return err
		}
		defer func() { _ = root.Close() }()
		for _, path := range []string{"/etc/syswarden/config/config.toml", "/etc/syswarden/config/modules/99-user.toml"} {
			if _, err := historicalRemovalCandidatePresent(root, path, 0, 0, func() {}); err != nil {
				return err
			}
		}
		return ReattestFirewallStatePreparedForRemoval()
	}
	retained, err := readOperatorConfigurationDecisions(operatorRetentionRecordsPath)
	if err != nil {
		return err
	}
	return retirePristineDefaultConfigurationWithDecisions("/etc/syswarden/config", check, retained)
}

func retirePristineDefaultConfiguration(directory string, guard func() error) error {
	return retirePristineDefaultConfigurationWithRetention(directory, guard, nil)
}

func retirePristineDefaultConfigurationWithRetention(directory string, guard func() error, retained map[string]bool, approvedProfiles ...LegacyLogRetentionFile) error {
	return retirePristineDefaultConfigurationWithDecisions(directory, guard, operatorConfigurationDecisions{paths: retained, coreProfiles: approvedProfiles, legacyUser: retained[retainedMigrationUserPath]})
}

func retirePristineDefaultConfigurationWithDecisions(directory string, guard func() error, retained operatorConfigurationDecisions) error {
	if guard == nil {
		return fmt.Errorf("default configuration retirement requires a complete removal guard")
	}
	if err := guard(); err != nil {
		return err
	}
	if err := config.CheckModularRetirementState(directory); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	models, err := config.DefaultModularFileVariants(directory)
	if err != nil {
		return err
	}
	paths := make([]string, 0, len(models))
	for relative := range models {
		paths = append(paths, relative)
	}
	slices.Sort(paths)
	type candidate struct {
		relative string
		content  string
		original *os.File
		marked   bool
	}
	var exact []candidate
	var profile *retainedMigrationProfile
	var masterUserScope, masterFingerprint string
	defer func() {
		for _, item := range exact {
			_ = item.original.Close()
		}
	}()
	for _, relative := range paths {
		if retained.paths["/etc/syswarden/config/"+filepath.ToSlash(relative)] {
			continue
		}
		path := filepath.Join(directory, relative)
		parent, err := openExistingPinnedServiceDirectory(filepath.Dir(path))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		before, statErr := parent.root.Lstat(filepath.Base(path))
		if errors.Is(statErr, fs.ErrNotExist) {
			parent.close()
			continue
		}
		if statErr != nil {
			parent.close()
			return statErr
		}
		content, readErr := readDefaultRetirementCandidate(parent, filepath.Base(path), before)
		if readErr == nil {
			var original *os.File
			var marked bool
			original, marked, readErr = openRetirableConfigurationFile(parent, filepath.Base(path), relative, before, content, models[relative])
			if original != nil {
				exact = append(exact, candidate{relative, string(content), original, marked})
				if relative == "config.toml" && marked && config.DeclaresMigrationDefaults(content) {
					_, _, masterUserScope, readErr = config.GeneratedMigrationOriginGeneration(parent.root, original, relative, sha256.Sum256(content))
					if readErr == nil && retained.paths[retainedMigrationUserPath] && !retained.legacyUser && config.MigrationScopePreservesUser(masterUserScope) {
						masterFingerprint, readErr = config.RetainedUserMasterFingerprint(parent.root, original, sha256.Sum256(content), masterUserScope)
					}
					if readErr == nil {
						readErr = verifyMigrationUserBeforeMaster(directory, masterUserScope, masterFingerprint, retained)
					}
					if readErr == nil {
						profile, readErr = pinRetainedMigrationProfile(directory, content, retained.paths, retained.coreProfiles)
					}
					if profile != nil {
						defer profile.close()
					}
				}
			}
		}
		parent.close()
		if readErr != nil {
			return fmt.Errorf("inspect default configuration before retirement at %s: %w", path, readErr)
		}
	}
	// config.toml sorts first in the bounded catalog. Retire this master last
	// so a change to its approved operator copy leaves the master available.
	if len(exact) > 0 && exact[0].relative == "config.toml" && exact[0].marked {
		master := exact[0]
		copy(exact, exact[1:])
		exact[len(exact)-1] = master
	}
	// All candidate metadata has been inspected before the first deletion.
	// Each selected file is opened, matched and quarantined again at deletion.
	for _, item := range exact {
		if err := guard(); err != nil {
			return err
		}
		if err := config.CheckModularRetirementState(directory); err != nil {
			return err
		}
		path := filepath.Join(directory, item.relative)
		parent, err := openExistingPinnedServiceDirectory(filepath.Dir(path))
		if err != nil {
			return err
		}
		var checkProfile func() error
		if item.relative == "config.toml" && (profile != nil || config.MigrationScopePreservesUser(masterUserScope)) {
			checkProfile = func() error {
				digest := sha256.Sum256([]byte(item.content))
				_, proven, scope, err := config.GeneratedMigrationOriginGeneration(parent.root, item.original, item.relative, digest)
				if err != nil || !proven || scope != masterUserScope {
					return fmt.Errorf("migration master origin changed during retirement")
				}
				if masterFingerprint != "" {
					current, err := config.RetainedUserMasterFingerprint(parent.root, item.original, digest, scope)
					if err != nil || current != masterFingerprint {
						return fmt.Errorf("migration master no longer matches the original fresh template decision")
					}
				}
				if err := verifyMigrationUserBeforeMaster(directory, masterUserScope, masterFingerprint, retained); err != nil {
					return err
				}
				if profile != nil {
					return profile.revalidate(directory)
				}
				return nil
			}
		}
		if item.relative == "modules/99-user.toml" && item.marked {
			checkProfile = func() error {
				eligible, _, err := configurationRetirementAuthority(parent, item.original, item.relative, []byte(item.content), models[item.relative])
				if err != nil || !eligible {
					return errors.Join(fmt.Errorf("original user override authority changed before retirement"), err)
				}
				return nil
			}
		}
		err = quarantineAndRemoveServiceArtifactWithFinalCheck(parent, filepath.Base(path), false, func(dir *pinnedServiceDirectory, name string) (os.FileInfo, error) {
			current, err := inspectSingleLinkExactServiceFileModes(dir, name, item.content, []os.FileMode{0600, 0640})
			if err != nil {
				return nil, err
			}
			original, err := item.original.Stat()
			if err != nil || !os.SameFile(original, current) {
				return nil, fmt.Errorf("configuration generation changed before retirement")
			}
			eligible, marked, err := configurationRetirementAuthority(dir, item.original, item.relative, []byte(item.content), models[item.relative])
			if err != nil || !eligible || marked != item.marked {
				return nil, errors.Join(fmt.Errorf("configuration creation authority changed before retirement"), err)
			}
			if checkProfile != nil {
				if err := checkProfile(); err != nil {
					return nil, err
				}
			}
			return current, nil
		}, unix.Renameat2, parent.sync, checkProfile)
		parent.close()
		if err != nil {
			return err
		}
	}
	return guard()
}

func configurationRetirementAuthority(parent *pinnedServiceDirectory, file *os.File, relative string, content []byte, models []string) (eligible, marked bool, err error) {
	present, proven, generation, err := config.GeneratedMigrationOriginGeneration(parent.root, file, filepath.ToSlash(relative), sha256.Sum256(content))
	if err == nil && relative == "modules/99-user.toml" {
		return migrationUserRetirementAuthority(parent, file, content, present, proven, generation)
	}
	if err == nil && !proven && config.DeclaresMigrationDefaults(content) {
		return false, present, fmt.Errorf("migration defaults at %s lack original creation evidence; preserve the file for explicit recovery", relative)
	}
	if err != nil || present {
		return proven, present, err
	}
	return slices.Contains(models, string(content)), false, nil
}

// A positive result returns the original open file. The removal phase keeps
// the descriptor across preflight, quarantine and final identity checks.
func openRetirableConfigurationFile(parent *pinnedServiceDirectory, name, relative string, before os.FileInfo, content []byte, models []string) (*os.File, bool, error) {
	file, err := parent.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, err
	}
	eligible := false
	defer func() {
		if !eligible {
			_ = file.Close()
		}
	}()
	opened, err := file.Stat()
	initial, initialErr := exactRemovalArtifactIdentity(before)
	openedIdentity, identityErr := exactRemovalArtifactIdentity(opened)
	if err != nil || initialErr != nil || identityErr != nil || openedIdentity != initial || initial.nlink != 1 {
		return nil, false, fmt.Errorf("configuration candidate changed before creation check")
	}
	proven, marked, err := configurationRetirementAuthority(parent, file, relative, content, models)
	if err != nil {
		return nil, false, err
	}
	after, err := parent.root.Lstat(name)
	afterIdentity, identityErr := exactRemovalArtifactIdentity(after)
	if err != nil || identityErr != nil || afterIdentity != initial {
		return nil, false, fmt.Errorf("configuration candidate changed during creation check")
	}
	if !proven {
		return nil, false, nil
	}
	if after.Mode().Perm() != 0600 && after.Mode().Perm() != 0640 {
		return nil, false, fmt.Errorf("generated configuration permissions changed")
	}
	eligible = true
	return file, marked, nil
}

func readDefaultRetirementCandidate(parent *pinnedServiceDirectory, name string, before os.FileInfo) ([]byte, error) {
	limit := int64(64 << 10)
	if name == "99-user.toml" {
		// The supported operator module may contain up to 256 KiB. Reading
		// it for literal comparison must not reject a valid retained module.
		limit = 256 << 10
	}
	return readRetirementCandidateBounded(parent, name, before, limit)
}

func readRetirementCandidateBounded(parent *pinnedServiceDirectory, name string, before os.FileInfo, limit int64) ([]byte, error) {
	if limit < 1 || limit > MaximumGeneratedFeedBytes {
		return nil, fmt.Errorf("retirement candidate read limit is invalid")
	}
	identity, err := exactRemovalArtifactIdentity(before)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
		before.Mode().Perm()&0037 != 0 || !serviceFileOwnedByCurrentUser(before) || identity.nlink != 1 || identity.size < 0 || identity.size > limit {
		return nil, fmt.Errorf("configuration candidate is not a bounded exclusive private regular file")
	}
	file, err := parent.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	openedIdentity, identityErr := exactRemovalArtifactIdentity(opened)
	if err != nil || identityErr != nil || openedIdentity != identity {
		return nil, fmt.Errorf("configuration candidate changed while opening")
	}
	content, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(content)) != identity.size {
		return nil, fmt.Errorf("configuration candidate changed while reading")
	}
	after, err := parent.root.Lstat(name)
	afterIdentity, identityErr := exactRemovalArtifactIdentity(after)
	if err != nil || identityErr != nil || afterIdentity != identity {
		return nil, fmt.Errorf("configuration candidate changed during inspection")
	}
	return content, nil
}
