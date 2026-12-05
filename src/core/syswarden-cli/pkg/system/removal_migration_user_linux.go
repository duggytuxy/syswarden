//go:build linux

package system

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"syswarden-cli/config"
)

var errRetiredMigrationMaster = errors.New("the user override has no named migration master")

const retainedMigrationUserPath = "/etc/syswarden/config/modules/99-user.toml"

func readMigrationMasterUserScope(modules *pinnedServiceDirectory, witness *string) (string, bool, error) {
	dir := filepath.Dir(modules.file.Name())
	masterParent, err := openExistingPinnedServiceDirectory(dir)
	if err != nil {
		return "", false, err
	}
	defer masterParent.close()
	moduleName, err := masterParent.root.Lstat("modules")
	moduleFD, fdErr := modules.file.Stat()
	if err != nil || fdErr != nil || !os.SameFile(moduleFD, moduleName) {
		return "", false, fmt.Errorf("user module parent changed while locating its migration master")
	}
	master, err := masterParent.root.OpenFile("config.toml", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, errRetiredMigrationMaster
	}
	if err != nil {
		return "", false, err
	}
	defer func() { _ = master.Close() }()
	before, err := master.Stat()
	if err != nil {
		return "", false, err
	}
	data, err := readDefaultRetirementCandidate(masterParent, "config.toml", before)
	if err != nil {
		return "", false, err
	}
	present, proven, scope, err := config.GeneratedMigrationOriginGeneration(masterParent.root, master, "config.toml", sha256.Sum256(data))
	if err != nil {
		return "", false, err
	}
	if (present || config.DeclaresMigrationDefaults(data)) && !proven {
		return "", false, fmt.Errorf("migration master lacks original creation authority")
	}
	if witness != nil && proven && config.MigrationScopePreservesUser(scope) {
		*witness, err = config.RetainedUserMasterFingerprint(masterParent.root, master, sha256.Sum256(data), scope)
		if err != nil {
			return "", false, err
		}
	}
	after, err := masterParent.root.Lstat("config.toml")
	initial, firstErr := exactRemovalArtifactIdentity(before)
	final, lastErr := exactRemovalArtifactIdentity(after)
	if err != nil || firstErr != nil || lastErr != nil || initial != final {
		return "", false, fmt.Errorf("migration master changed during user classification")
	}
	return scope, proven, nil
}

func migrationUserRetirementAuthority(parent *pinnedServiceDirectory, file *os.File, data []byte, present, proven bool, generation string) (bool, bool, error) {
	// Plain, unmarked original overrides remain eligible for an explicit
	// retention decision, even if they match a literal fresh template.
	if !proven && !config.DeclaresGeneratedUserTemplate(data) {
		return false, present, nil
	}
	scope, bound, err := readMigrationMasterUserScope(parent, nil)
	if err != nil {
		return false, present, err
	}
	if !bound {
		return false, present, fmt.Errorf("cannot authenticate the user file against its original migration master; preserve the configuration. If it occupies a dedicated volume without creation evidence, consult the dedicated configuration volume procedure in the product removal guide")
	}
	if config.MigrationScopePreservesUser(scope) {
		fingerprint, err := config.MigrationUserFingerprint(parent.root, file, sha256.Sum256(data))
		if err != nil || !config.MigrationScopeMatchesUser(scope, fingerprint) {
			return false, present, fmt.Errorf("migration user file differs from the originally preserved inode")
		}
		return false, present, nil
	}
	if !proven || generation != scope {
		return false, present, fmt.Errorf("user override lacks the current master's original generated file")
	}
	return true, true, nil
}

// A master's preservation witness is needed to review an already existing
// override. Keep the master until the operator has approved that original file.
func verifyMigrationUserBeforeMaster(directory, scope, masterFingerprint string, retained operatorConfigurationDecisions) error {
	if !config.MigrationScopePreservesUser(scope) {
		return nil
	}
	if !retained.paths[retainedMigrationUserPath] {
		return fmt.Errorf("preserve the migrated master and its original user file; review their retention with syswarden recover-removal --retain-operator-config")
	}
	parent, err := openExistingPinnedServiceDirectory(filepath.Join(directory, "modules"))
	if err != nil {
		return err
	}
	defer parent.close()
	file, err := parent.root.OpenFile("99-user.toml", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	content, err := readDefaultRetirementCandidate(parent, "99-user.toml", info)
	if err != nil {
		return err
	}
	actual, err := config.MigrationUserFingerprint(parent.root, file, sha256.Sum256(content))
	if err != nil || !config.MigrationScopeMatchesUser(scope, actual) {
		return fmt.Errorf("preserved user override changed before retirement of its master")
	}
	if !retained.legacyUser {
		fileState, err := retainedUserFileState(info, content)
		if err != nil {
			return err
		}
		present, proven, generation, err := config.GeneratedMigrationOriginGeneration(parent.root, file, "modules/99-user.toml", sha256.Sum256(content))
		fileState.CreationProvenance = true
		expected := RetainedFreshTemplateOrigin{File: fileState, UserFingerprint: actual, MasterFingerprint: masterFingerprint}
		if err != nil || !present || !proven || generation != "" || !retained.keepsFreshTemplate(expected) {
			return fmt.Errorf("preserve the migrated master until the original fresh user template and both origin fingerprints match the reviewed retention decision")
		}
	}
	after, err := parent.root.Lstat("99-user.toml")
	initial, firstErr := exactRemovalArtifactIdentity(info)
	final, lastErr := exactRemovalArtifactIdentity(after)
	if err != nil || firstErr != nil || lastErr != nil || initial != final {
		return fmt.Errorf("preserved user override changed during its final identity check")
	}
	return nil
}

// inspectRetainedFreshTemplate identifies only the unchanged current template
// preserved across a migration. A positive read grants retention at this path.
func inspectRetainedFreshTemplate(parent *pinnedServiceDirectory, content []byte, item LegacyLogRetentionFile, models []string) (*RetainedFreshTemplateOrigin, error) {
	if len(models) == 0 || string(content) != models[0] {
		return nil, nil
	}
	file, err := parent.root.OpenFile("99-user.toml", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	observed, err := retainedUserFileState(info, content)
	if err != nil || observed != item {
		return nil, fmt.Errorf("user template changed before its origin review")
	}
	digest := sha256.Sum256(content)
	present, proven, generation, err := config.GeneratedMigrationOriginGeneration(parent.root, file, "modules/99-user.toml", digest)
	if err != nil || !present || !proven || generation != "" {
		return nil, err
	}
	var masterFingerprint string
	scope, bound, err := readMigrationMasterUserScope(parent, &masterFingerprint)
	if err != nil || !bound || !config.MigrationScopePreservesUser(scope) {
		return nil, err
	}
	fingerprint, err := config.MigrationUserFingerprint(parent.root, file, digest)
	if err != nil || !config.MigrationScopeMatchesUser(scope, fingerprint) {
		return nil, fmt.Errorf("fresh user template differs from its migration master's original witness")
	}
	current, err := parent.root.Lstat("99-user.toml")
	if err != nil {
		return nil, err
	}
	confirmed, err := retainedUserFileState(current, content)
	if err != nil || confirmed != item {
		return nil, fmt.Errorf("user template changed while verifying its retained origin")
	}
	item.CreationProvenance = true
	return &RetainedFreshTemplateOrigin{File: item, UserFingerprint: fingerprint, MasterFingerprint: masterFingerprint}, nil
}

func retainedUserFileState(info os.FileInfo, content []byte) (LegacyLogRetentionFile, error) {
	id, err := exactRemovalArtifactIdentity(info)
	if err != nil {
		return LegacyLogRetentionFile{}, err
	}
	return LegacyLogRetentionFile{Path: retainedMigrationUserPath, Identity: legacyLogPlanIdentity(id), Size: id.size, Modified: id.mtime, Changed: id.ctime, SHA256: fmt.Sprintf("%x", sha256.Sum256(content))}, nil
}

// The master may be retired only after publishing the companion decision.
// Its historical fingerprint comes from that decision. The named user file
// must still authenticate its own original generation and exact content.
func verifyFreshTemplateAfterMaster(parent *pinnedServiceDirectory, content []byte, expected RetainedFreshTemplateOrigin, models []string) error {
	if len(models) == 0 || string(content) != models[0] {
		return fmt.Errorf("reviewed fresh user template changed after retirement of its master")
	}
	file, err := parent.root.OpenFile("99-user.toml", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	state, err := retainedUserFileState(info, content)
	state.CreationProvenance = true
	if err != nil || state != expected.File {
		return fmt.Errorf("reviewed fresh user template lost its original file")
	}
	digest := sha256.Sum256(content)
	present, proven, generation, err := config.GeneratedMigrationOriginGeneration(parent.root, file, "modules/99-user.toml", digest)
	if err != nil || !present || !proven || generation != "" {
		return fmt.Errorf("reviewed fresh user template no longer authenticates its creation")
	}
	fingerprint, err := config.MigrationUserFingerprint(parent.root, file, digest)
	if err != nil || fingerprint != expected.UserFingerprint {
		return fmt.Errorf("reviewed fresh user template differs from its retained fingerprint")
	}
	return nil
}
