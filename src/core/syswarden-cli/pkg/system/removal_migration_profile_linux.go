//go:build linux

package system

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"syswarden-cli/config"
)

const retainedMigrationProfilePath = "/etc/syswarden/config/modules/00-core.toml"

type retainedMigrationProfile struct {
	parent   *pinnedServiceDirectory
	file     *os.File
	approved LegacyLogRetentionFile
}

// The caller has authenticated the original marked migration master. Its
// unconfigured profile has a second, operator-owned declaration in 00-core.
func pinRetainedMigrationProfile(directory string, master []byte, retained map[string]bool, decisions []LegacyLogRetentionFile) (*retainedMigrationProfile, error) {
	profile, err := config.MigrationDocumentInstallProfile("config.toml", master)
	if err != nil || profile != config.UnconfiguredInstallProfile {
		return nil, err
	}
	if !retained[retainedMigrationProfilePath] || len(decisions) == 0 {
		return nil, fmt.Errorf("preserve migrated master until its operator profile has an approved retention decision")
	}
	parent, err := openExistingPinnedServiceDirectory(filepath.Join(directory, "modules"))
	if err != nil {
		return nil, err
	}
	file, err := parent.root.OpenFile("00-core.toml", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		parent.close()
		return nil, err
	}
	held := &retainedMigrationProfile{parent: parent, file: file}
	current, err := held.observe(directory)
	if err != nil || !slices.Contains(decisions, current) {
		held.close()
		return nil, fmt.Errorf("preserve migrated master because its operator profile differs from the approved file")
	}
	held.approved = current
	return held, nil
}

func (p *retainedMigrationProfile) close() {
	_ = p.file.Close()
	p.parent.close()
}

func (p *retainedMigrationProfile) observe(directory string) (LegacyLogRetentionFile, error) {
	var empty LegacyLogRetentionFile
	named, err := openExistingPinnedServiceDirectory(filepath.Join(directory, "modules"))
	if err != nil {
		return empty, err
	}
	defer named.close()
	originalParent, err := p.parent.file.Stat()
	currentParent, currentErr := named.file.Stat()
	if err != nil || currentErr != nil || !os.SameFile(originalParent, currentParent) {
		return empty, fmt.Errorf("operator profile directory changed during retirement")
	}
	original, err := p.file.Stat()
	current, currentErr := named.root.Lstat("00-core.toml")
	if err != nil || currentErr != nil || !os.SameFile(original, current) {
		return empty, fmt.Errorf("operator profile file changed during retirement")
	}
	content, err := readRetirementCandidateBounded(named, "00-core.toml", current, 256<<10)
	if err != nil {
		return empty, err
	}
	profile, err := config.MigrationDocumentInstallProfile("modules/00-core.toml", content)
	if err != nil || profile != config.UnconfiguredInstallProfile {
		return empty, fmt.Errorf("operator core module lacks the matching migration profile")
	}
	id, err := exactRemovalArtifactIdentity(current)
	if err != nil {
		return empty, err
	}
	// Reading through the pinned parent still succeeds if it is moved. Verify
	// that the live modules directory still names this parent at readback.
	liveParent, err := os.Lstat(filepath.Join(directory, "modules")) // #nosec G703 -- Revalidate the originally pinned directory without following its final name.
	if err != nil || !os.SameFile(originalParent, liveParent) {
		return empty, fmt.Errorf("operator profile directory moved during readback")
	}
	return LegacyLogRetentionFile{Path: retainedMigrationProfilePath, Identity: legacyLogPlanIdentity(id), Size: id.size,
		Modified: id.mtime, Changed: id.ctime, SHA256: fmt.Sprintf("%x", sha256.Sum256(content))}, nil
}

func (p *retainedMigrationProfile) revalidate(directory string) error {
	current, err := p.observe(directory)
	if err != nil || current != p.approved {
		return fmt.Errorf("preserve migrated master because its approved operator profile changed during retirement")
	}
	return nil
}
