//go:build !linux

package config

import (
	"fmt"
	"os"
)

func publishScopedMigrationMaster(string, []byte, string, string) error {
	return fmt.Errorf("migration destination provenance requires Linux")
}

func migrationOwnsUserModule(*os.Root, os.FileInfo, []byte, string) (bool, error) { return false, nil }

func observeMigrationUserScope(*os.Root, os.FileInfo, []byte, string) (string, error) {
	return "", fmt.Errorf("migration user provenance requires Linux")
}

func validInitialMigrationUser(string) bool { return false }

func publishGeneratedMigrationFile(string, string, string, []byte) error {
	return fmt.Errorf("generated migration provenance requires Linux")
}

func publishMigrationDestination(string, string, string, []byte, bool) error {
	return fmt.Errorf("migration destination provenance requires Linux")
}

func publishNewGeneratedConfigFile(directory, name, _ string, content []byte) error {
	return writeMissingSecureFile(directory, name, content)
}

func publishNewMigrationUserFile(directory, name string, content []byte, _ string) error {
	return writeMissingSecureFile(directory, name, content)
}

func replaceSecureConfigFile(string, string, []byte, *secureFileIdentity, func() error, func() error, func() error) error {
	return fmt.Errorf("atomic configuration replacement requires Linux renameat2 support")
}

func replaceValidatedUserModule(string, string, []byte, *secureFileIdentity, func() error, func() error, func() error) error {
	return fmt.Errorf("validated user module publication requires Linux renameat2 support")
}

func replaceReportingFile(string, tomlEditTarget, []byte, *secureFileIdentity, func() error, func() error) error {
	return fmt.Errorf("reporting migration requires Linux renameat2 support")
}

func publishReviewedModule(*moduleProposalState, func() error, func() error, func() error) error {
	return fmt.Errorf("reviewed configuration publication requires Linux renameat2 support")
}

func applyModuleEditRecovery(*moduleEditRecoveryState, func() error) error {
	return fmt.Errorf("configuration edit recovery requires Linux renameat2 support")
}
