//go:build linux

package system

import (
	"context"
	"errors"
	"os"
)

// Only a read-only process inventory may observe the held non-executable source.
// The command executor and ordinary removal scanner retain their executable
// checks. A differently named or substituted inode gets no permission exception.
func historicalNativeProcessInventoryValidator(ctx context.Context, strict func(string) error) func(string) error {
	return func(path string) error {
		if ctx == nil || strict == nil {
			return errors.New("historical process inventory requires live read-only dependencies")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return strict(path)
		}
		identity, err := apkLauncherIdentity(info)
		if err != nil {
			return err
		}
		owner, err := historicalNativeObservationOwner(ctx, path, identity)
		if err != nil {
			return err
		}
		if owner == nil {
			return strict(path)
		}
		return owner.Validate(false)
	}
}
