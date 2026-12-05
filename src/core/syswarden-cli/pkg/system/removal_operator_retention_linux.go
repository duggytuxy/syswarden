//go:build linux

package system

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const operatorRetentionRecordsPath = "/var/backups/syswarden-retired-v1/operator-configuration"

func isRetainedOperatorConfiguration(path string, approved map[string]bool) bool {
	return isSSHOperatorConfiguration(path) || path == "/etc/syswarden/config/modules/99-user.toml" || approved[path] && operatorRetentionPath(path)
}

func operatorConfigurationRetentionGuard() error {
	return legacyRetentionGuard(legacyRetentionProfile{directory: "/etc/syswarden/config", backupKind: "operator-configuration"})
}

func InspectOperatorConfigurationRetention() (OperatorConfigurationRetentionPlan, error) {
	plan, _, err := operatorConfigurationRetention(false, "")
	return plan, err
}

func inspectGuardedOperatorRetention() (OperatorConfigurationRetentionPlan, error) {
	if err := operatorConfigurationRetentionGuard(); err != nil {
		return OperatorConfigurationRetentionPlan{}, err
	}
	plan, err := inspectOperatorConfigurationRetention("/etc/syswarden/config")
	if err != nil {
		return plan, err
	}
	return plan, operatorConfigurationRetentionGuard()
}

func ApplyOperatorConfigurationRetention(expected string) (OperatorConfigurationRetentionPlan, string, error) {
	return operatorConfigurationRetention(true, expected)
}

func operatorConfigurationRetention(apply bool, expected string) (plan OperatorConfigurationRetentionPlan, path string, err error) {
	err = withDebHistoryRetention(func() error {
		var actionErr error
		if apply {
			plan, path, actionErr = applyOperatorConfigurationRetention("/etc/syswarden/config", "/var/backups", expected, operatorConfigurationRetentionGuard)
		} else {
			plan, actionErr = inspectGuardedOperatorRetention()
		}
		return actionErr
	})
	return plan, path, err
}

func applyOperatorConfigurationRetention(directory, backupParent, expected string, guard func() error) (OperatorConfigurationRetentionPlan, string, error) {
	var empty OperatorConfigurationRetentionPlan
	digest, err := hex.DecodeString(expected)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != expected || guard == nil {
		return empty, "", fmt.Errorf("operator configuration retention requires the exact reviewed lowercase SHA-256 and complete guards")
	}
	if err := guard(); err != nil {
		return empty, "", err
	}
	records := filepath.Join(backupParent, "syswarden-retired-v1/operator-configuration")
	path := filepath.Join(records, expected+".retention")
	// An acknowledged decision survives later administrator edits. Exact retry
	// validates the immutable decision, rather than adopting new paths or bytes.
	if plan, err := readOperatorRetentionDecision(records, expected+".retention"); err == nil {
		return plan, path, guard()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return empty, "", err
	}
	if plan, err := persistedFreshTemplatePlan(records, expected); err == nil {
		return plan, filepath.Join(filepath.Dir(records), freshTemplateRetentionDirectory, expected+".retention"), guard()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return empty, "", err
	}
	plan, err := inspectOperatorConfigurationRetention(directory)
	if err != nil {
		return empty, "", err
	}
	wire, err := operatorRetentionDecisionWire(plan)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(wire)) != expected {
		return empty, "", fmt.Errorf("operator configuration inventory changed; repeat the read-only inspection")
	}
	if err := ensureOperatorRetentionRecords(backupParent); err != nil {
		return empty, "", err
	}
	if err := guard(); err != nil {
		return empty, "", err
	}
	confirmed, err := inspectOperatorConfigurationRetention(directory)
	actual, digestErr := OperatorConfigurationRetentionPlanSHA256(confirmed)
	if err != nil || digestErr != nil || actual != expected {
		return empty, "", fmt.Errorf("operator configuration changed before recording its retention decision")
	}
	if template := plan.RetainedFreshTemplate; template != nil {
		// Commit the administrator-only v1 decision first. A partial write
		// cannot release the master. An exact retry can finish the companion.
		if len(plan.Files) != 0 {
			if err := publishAdministratorProjection(records, plan); err != nil {
				return empty, "", err
			}
		}
		if err := ensureRetentionDirectory(backupParent, freshTemplateRetentionDirectory); err != nil {
			return empty, "", err
		}
		if err := guard(); err != nil {
			return empty, "", err
		}
		confirmed, err := inspectOperatorConfigurationRetention(directory)
		actual, digestErr := OperatorConfigurationRetentionPlanSHA256(confirmed)
		if err != nil || digestErr != nil || actual != expected {
			return empty, "", fmt.Errorf("fresh template or its master changed before recording the approved retention")
		}
		path = filepath.Join(filepath.Dir(records), freshTemplateRetentionDirectory, expected+".retention")
		owner := template.File.Identity
		if err := publishExactRemovalRecordAt(path, string(wire), owner.UID, owner.GID); err != nil {
			return empty, "", err
		}
		if _, err := persistedFreshTemplatePlan(records, expected); err != nil {
			return empty, "", err
		}
	} else if err := publishAdministratorProjection(records, plan); err != nil {
		return empty, "", err
	}
	return plan, path, guard()
}

func administratorProjection(plan OperatorConfigurationRetentionPlan) OperatorConfigurationRetentionPlan {
	return OperatorConfigurationRetentionPlan{Schema: operatorRetentionSchema, Authority: operatorRetentionAuthority, Files: plan.Files}
}

func publishAdministratorProjection(records string, plan OperatorConfigurationRetentionPlan) error {
	wire, err := encodeOperatorConfigurationRetention(administratorProjection(plan))
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%x.retention", sha256.Sum256(wire))
	owner := plan.Files[0].Identity
	if err := publishExactRemovalRecordAt(filepath.Join(records, name), string(wire), owner.UID, owner.GID); err != nil {
		return err
	}
	_, err = readOperatorRetentionDecision(records, name)
	return err
}

func ensureOperatorRetentionRecords(parentPath string) error {
	return ensureRetentionDirectory(parentPath, "operator-configuration")
}

func ensureRetentionDirectory(parentPath, leaf string) error {
	if leaf != "operator-configuration" && leaf != freshTemplateRetentionDirectory {
		return fmt.Errorf("invalid configuration retention directory")
	}
	for _, name := range []string{"syswarden-retired-v1", leaf} {
		parent, err := openExistingPinnedServiceDirectory(parentPath)
		if err != nil {
			return err
		}
		err = parent.root.Mkdir(name, 0700)
		if err != nil && !errors.Is(err, fs.ErrExist) {
			parent.close()
			return err
		}
		info, err := parent.root.Lstat(name)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !serviceFileOwnedByCurrentUser(info) {
			parent.close()
			return fmt.Errorf("operator retention records require a private owner-controlled directory")
		}
		err = parent.sync()
		parent.close()
		if err != nil {
			return err
		}
		parentPath = filepath.Join(parentPath, name)
	}
	return nil
}

func readOperatorRetentionDecision(directory, name string) (OperatorConfigurationRetentionPlan, error) {
	var empty OperatorConfigurationRetentionPlan
	if filepath.Base(directory) != "operator-configuration" {
		return empty, fmt.Errorf("unexpected operator retention records location")
	}
	wire, err := readRetentionDecisionWire(directory, name)
	if err != nil {
		return empty, err
	}
	plan, err := decodeOperatorConfigurationRetention(wire)
	if err != nil {
		return empty, err
	}
	for _, file := range plan.Files {
		if int64(file.Identity.UID) != int64(os.Geteuid()) || int64(file.Identity.GID) != int64(os.Getegid()) {
			return empty, fmt.Errorf("operator retention decision has an unexpected original owner")
		}
	}
	return plan, nil
}

func readRetentionDecisionWire(directory, name string) ([]byte, error) {
	if len(name) != 64+len(".retention") || !strings.HasSuffix(name, ".retention") || !validSHA256(strings.TrimSuffix(name, ".retention")) {
		return nil, fmt.Errorf("invalid operator retention decision name")
	}
	if err := attestRetentionAncestry(directory, filepath.Base(directory)); err != nil {
		return nil, err
	}
	parent, err := openExistingPinnedServiceDirectory(directory)
	if err != nil {
		return nil, err
	}
	defer parent.close()
	info, err := parent.root.Stat(".")
	if err != nil || info.Mode().Perm() != 0700 {
		return nil, fmt.Errorf("operator retention decision directory is not private")
	}
	before, err := parent.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	wire, err := readRetirementCandidateBounded(parent, name, before, 64<<10)
	if err != nil || before.Mode().Perm() != 0600 || name != fmt.Sprintf("%x.retention", sha256.Sum256(wire)) {
		return nil, fmt.Errorf("operator retention decision differs from its private canonical record")
	}
	return wire, nil
}

func retainedOperatorConfigurationPaths(directory string) (map[string]bool, error) {
	retained, err := readOperatorConfigurationDecisions(directory)
	return retained.paths, err
}

type operatorConfigurationDecisions struct {
	paths         map[string]bool
	coreProfiles  []LegacyLogRetentionFile
	userOverrides []reviewedUserOverride
	legacyUser    bool
}

func (d operatorConfigurationDecisions) keepsFreshTemplate(expected RetainedFreshTemplateOrigin) bool {
	for _, decision := range d.userOverrides {
		if decision.origin != nil && *decision.origin == expected {
			return true
		}
	}
	return false
}

func readOperatorConfigurationDecisions(directory string) (operatorConfigurationDecisions, error) {
	return readOperatorConfigurationDecisionsWith(directory, nil)
}

func readOperatorConfigurationDecisionsWith(directory string, observed func(string, OperatorConfigurationRetentionPlan)) (operatorConfigurationDecisions, error) {
	retained := operatorConfigurationDecisions{paths: make(map[string]bool)}
	if filepath.Base(directory) != "operator-configuration" {
		return operatorConfigurationDecisions{}, fmt.Errorf("unexpected operator retention directory")
	}
	for _, leaf := range []string{"operator-configuration", freshTemplateRetentionDirectory} {
		dir := filepath.Join(filepath.Dir(directory), leaf)
		if err := attestRetentionAncestry(dir, leaf); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return operatorConfigurationDecisions{}, err
		}
		if err := retained.readDirectory(dir, directory, observed); err != nil {
			return operatorConfigurationDecisions{}, err
		}
	}
	return retained, nil
}

func (retained *operatorConfigurationDecisions) readDirectory(directory, operatorDirectory string, observed func(string, OperatorConfigurationRetentionPlan)) error {
	root, err := openExistingPinnedServiceDirectory(directory)
	if err != nil {
		return err
	}
	defer root.close()
	info, err := root.root.Stat(".")
	if err != nil || info.Mode().Perm() != 0700 {
		return fmt.Errorf("operator retention decisions require private storage")
	}
	entries, err := readBoundedSharedRemovalEntries(root.root)
	if err != nil || len(entries) > 128 {
		return fmt.Errorf("operator retention decision inventory exceeds its bound")
	}
	for _, entry := range entries {
		var plan OperatorConfigurationRetentionPlan
		if directory == operatorDirectory {
			plan, err = readOperatorRetentionDecision(operatorDirectory, entry.Name())
		} else {
			if !strings.HasSuffix(entry.Name(), ".retention") {
				return fmt.Errorf("unexpected fresh template retention record")
			}
			plan, err = persistedFreshTemplatePlan(operatorDirectory, strings.TrimSuffix(entry.Name(), ".retention"))
		}
		if err != nil {
			return err
		}
		if observed != nil {
			observed(entry.Name(), plan)
		}
		if template := plan.RetainedFreshTemplate; template != nil {
			retained.paths[retainedMigrationUserPath] = true
			file := template.File
			file.CreationProvenance = false // Match the observed metadata before assigning its reviewed origin.
			retained.userOverrides = append(retained.userOverrides, reviewedUserOverride{file: file, origin: template})
			continue
		}
		for _, file := range plan.Files {
			retained.paths[file.Path] = true
			if file.Path == retainedMigrationUserPath {
				retained.legacyUser = true
				retained.userOverrides = append(retained.userOverrides, reviewedUserOverride{file: file})
			}
			if file.Path == retainedMigrationProfilePath {
				retained.coreProfiles = append(retained.coreProfiles, file)
			}
		}
	}
	after, err := root.root.Stat(".")
	if err != nil || !os.SameFile(info, after) || info.ModTime() != after.ModTime() {
		return fmt.Errorf("operator retention decision inventory changed")
	}
	return nil
}

func attestRetentionAncestry(directory, leaf string) error {
	parentPath := filepath.Dir(filepath.Dir(directory))
	if leaf != "operator-configuration" && leaf != freshTemplateRetentionDirectory || filepath.Join(parentPath, "syswarden-retired-v1", leaf) != directory {
		return fmt.Errorf("operator retention records escaped the bounded backup layout")
	}
	parent, err := openExistingPinnedServiceDirectory(parentPath)
	if err != nil {
		return err
	}
	defer parent.close()
	info, err := parent.root.Stat(".")
	if err != nil {
		return err
	}
	identity, err := exactRemovalArtifactIdentity(info)
	if err != nil {
		return err
	}
	present, err := historicalRemovalCandidatePresent(parent.root, "/syswarden-retired-v1/"+leaf, identity.uid, identity.gid, nil)
	if err != nil {
		return err
	}
	if !present {
		return fs.ErrNotExist
	}
	retired, err := parent.root.Lstat("syswarden-retired-v1")
	if err != nil || retired.Mode().Perm() != 0700 {
		return fmt.Errorf("operator retention backup parent is not private")
	}
	return preflightRemovalMountBoundariesAt([]string{directory}, readProcRemovalMountInfo)
}
