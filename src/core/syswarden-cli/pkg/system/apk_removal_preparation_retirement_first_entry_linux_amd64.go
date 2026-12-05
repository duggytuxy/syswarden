//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"syswarden-cli/pkg/preparationdebt"
)

// This read-only prerequisite admits only an unused first-entry namespace.
// Successful inspection grants no owner, reserves no namespace and cannot
// replace the supervisor's later exclusive mkdir and original descriptor checks.
func validateAPKAbsentImageRetirementFirstEntry(ctx context.Context, c *apkRemovalConsumerCustody, scope apkRemovalPreparationScope) (result error) {
	if ctx == nil || ctx.Err() != nil || c == nil || !c.original() || c.preparation != nil || c.closed || c.failed || !apkRemovalImageOnlyPurpose(scope.Purpose) || os.Geteuid() != 0 || os.Getegid() != 0 {
		return errors.New("APK retirement first-entry prerequisite lacks original unused root consumer custody")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK retirement first-entry prerequisite requires a finite deadline")
	}
	if _, _, err := scope.canonical(); err != nil {
		return err
	}
	if err := c.Revalidate(ctx); err != nil {
		return err
	}
	var parents []*pinnedServiceDirectory
	paths := []string{"/", "/var", "/var/backups"}
	defer func() {
		for i, d := range parents {
			result = errors.Join(result, attestRetainedDirectoryParent(paths[i], d, false))
		}
		for _, d := range parents {
			result = errors.Join(result, d.file.Close(), d.root.Close())
		}
	}()
	for _, path := range paths {
		d, err := openExistingPinnedServiceDirectory(path)
		if err != nil {
			return err
		}
		parents = append(parents, d)
	}
	parent := parents[2]
	if err := checkAPKRemovalWitnessFilesystem(parent); err != nil {
		return err
	}
	for _, path := range []string{preparationdebt.CatalogRoot, preparationdebt.ActiveRoot} {
		if _, err := parent.root.Lstat(filepath.Base(path)); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("APK retirement first-entry prerequisite preserves existing preparation or catalog debt"), err)
		}
	}
	return c.Revalidate(ctx)
}
