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

func readMigrationMasterUserScope(modules *pinnedServiceDirectory) (string, bool, error) {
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
	scope, bound, err := readMigrationMasterUserScope(parent)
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
func verifyMigrationUserBeforeMaster(directory, scope string, retained map[string]bool) error {
	if !config.MigrationScopePreservesUser(scope) {
		return nil
	}
	if !retained[retainedMigrationUserPath] {
		return fmt.Errorf("preserve migrated master until the original user override is approved with syswarden recover-removal --retain-operator-config")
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
	after, err := parent.root.Lstat("99-user.toml")
	initial, firstErr := exactRemovalArtifactIdentity(info)
	final, lastErr := exactRemovalArtifactIdentity(after)
	if err != nil || firstErr != nil || lastErr != nil || initial != final {
		return fmt.Errorf("preserved user override changed during its final identity check")
	}
	return nil
}
