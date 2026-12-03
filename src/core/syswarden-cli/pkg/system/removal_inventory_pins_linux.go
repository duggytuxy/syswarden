//go:build linux

package system

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Keep the original inode allocated throughout an inventory comparison. O_PATH
// also pins symlinks without following them or opening a device for I/O.
type removalInventoryPins []*os.File

func (pins *removalInventoryPins) hold(root *os.Root, name string, expected removalArtifactIdentity) error {
	if pins == nil {
		return nil
	}
	file, err := root.OpenFile(name, unix.O_PATH|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	*pins = append(*pins, file)
	info, err := file.Stat()
	actual, identityErr := exactRemovalArtifactIdentity(info)
	if err != nil || identityErr != nil || actual != expected {
		return errors.Join(errors.New("removal inventory changed while pinning its original entry"), err, identityErr)
	}
	return nil
}

func (pins removalInventoryPins) close() error {
	var result error
	for _, file := range pins {
		result = errors.Join(result, file.Close())
	}
	return result
}
