//go:build linux

package system

import (
	"errors"
	"fmt"
	"path/filepath"
)

func nativeRemovalOperatorAdmission() error {
	return nativeRemovalOperatorAdmissionAt("/etc/syswarden/config", operatorRetentionRecordsPath)
}

func nativeRemovalOperatorAdmissionAt(configuration, records string) error {
	return nativeRemovalOperatorAdmissionUsing(configuration, records, inspectOperatorConfigurationRetentionInventory)
}

func nativeRemovalOperatorAdmissionUsing(configuration, records string, inspect func(string, bool, ...reviewedUserOverride) (OperatorConfigurationRetentionPlan, error)) error {
	uid, gid, err := nativeRemovalEffectiveIDs()
	if err != nil {
		return err
	}
	parent := filepath.Dir(configuration)
	anchor, err := openExistingPinnedServiceDirectory(filepath.Dir(parent))
	if err != nil {
		return err
	}
	name := "/" + filepath.Base(parent) + "/" + filepath.Base(configuration)
	present, err := historicalRemovalCandidatePresent(anchor.root, name, uid, gid, nil)
	anchor.close()
	if err != nil || !present {
		return err
	}
	// Only the confirmed absence above permits admission. A disappearing
	// configuration member after enumeration leaves the inventory incomplete.
	plan, inspectErr := inspect(configuration, false)
	if inspectErr != nil && !errors.Is(inspectErr, errRetiredMigrationMaster) {
		return inspectErr
	}
	decisions, err := readOperatorConfigurationDecisions(records)
	if err != nil {
		return err
	}
	if inspectErr != nil {
		if len(decisions.userOverrides) == 0 {
			return inspectErr
		}
		plan, err = inspect(configuration, false, decisions.userOverrides...)
		if err != nil {
			return err
		}
	}
	if origin := plan.RetainedFreshTemplate; origin != nil && !decisions.legacyUser && !decisions.keepsFreshTemplate(*origin) {
		return fmt.Errorf("preserve the original fresh user template and its migration master; review their retention with syswarden recover-removal --retain-operator-config")
	}
	for _, file := range plan.Files {
		if !isRetainedOperatorConfiguration(file.Path, decisions.paths) {
			return fmt.Errorf("native removal preserves unreviewed administrator configuration at %q; run 'sudo syswarden prepare-package-removal' to establish the separate removal barrier, then review 'sudo syswarden recover-removal --retain-operator-config' before retrying the native request", file.Path)
		}
	}
	return nil
}
