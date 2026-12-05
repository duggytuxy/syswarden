//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

// A fixed namespace is debt even if empty, malformed or terminal. No ordinary
// route adopts, retires or infers absence by deleting a receipt or its marker.
// This read-only check grants no recovery or mode-changing authority.
func refuseAPKRemovalPreparationDebt(ctx context.Context) error {
	return refuseAPKRemovalPreparationDebtAt(ctx, "/")
}

func refuseAPKRemovalPreparationDebtAt(ctx context.Context, host string) (result error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return errors.New("APK preparation debt inspection requires exact protected ancestry")
	}
	var directories []*pinnedServiceDirectory
	var paths []string
	defer func() {
		for i, directory := range directories {
			result = errors.Join(result, attestRetainedDirectoryParent(paths[i], directory, false))
		}
		for _, directory := range directories {
			result = errors.Join(result, directory.file.Close(), directory.root.Close())
		}
	}()
	current := host
	for _, part := range []string{"", "var", "backups"} {
		if part != "" {
			current = filepath.Join(current, part)
		}
		directory, err := openExistingPinnedServiceDirectory(current)
		if err != nil {
			if part == "backups" && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		directories = append(directories, directory)
		paths = append(paths, current)
		if part != "backups" {
			continue
		}
		_, found := directory.root.Lstat(filepath.Base(apkRemovalPreparationRoot))
		if found == nil {
			return errors.New("APK preparation has retained original effect debt; preserve its fixed journal before another lifecycle operation")
		}
		if !errors.Is(found, os.ErrNotExist) {
			return found
		}
		return ctx.Err()
	}
	return errors.New("APK preparation debt inspection did not retain its parent")
}
