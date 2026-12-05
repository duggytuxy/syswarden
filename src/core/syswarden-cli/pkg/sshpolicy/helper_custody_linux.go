//go:build linux

package sshpolicy

import (
	"context"
	"errors"
	"os"
	"path"
	"reflect"

	"golang.org/x/sys/unix"
)

type sshHeldHelper struct {
	state  inventoryStamp
	digest string
}

// Retain read leases and path watches after the initial content verification.
// Repeated boundary checks can then verify kernel identities and uninterrupted
// custody without hashing the same unchanged helper thousands of times.
func pinSSHHelperCustody(ctx context.Context, root *os.File, uid int, expected map[string]sshHeldHelper) (*sshConfigurationCustody, error) {
	if ctx == nil || root == nil || len(expected) == 0 || len(expected) > 3 {
		return nil, ErrInventoryUnsafe
	}
	capture := func() (inventorySnapshot, error) {
		reader := inventoryReader{root: root, uid: uid, state: inventorySnapshot{files: map[string][]byte{}, nodes: map[string]inventoryStamp{}}}
		for _, name := range sortedKeys(expected) {
			directory, err := reader.openDirectory(path.Dir(name))
			if err != nil || directory == nil {
				return inventorySnapshot{}, errors.Join(ErrInventoryUnsafe, err)
			}
			file, state, digest, err := readSSHExecutable(directory, path.Base(name), uid)
			if file != nil {
				err = errors.Join(err, file.Close())
			}
			err = errors.Join(err, directory.Close())
			if err != nil || (sshHeldHelper{state, digest}) != expected[name] {
				return inventorySnapshot{}, errors.Join(ErrInventoryChanged, err)
			}
			if err = reader.observe(name, state); err != nil {
				return inventorySnapshot{}, err
			}
			reader.state.files[name] = []byte(digest)
		}
		return reader.state, nil
	}
	snapshot, err := capture()
	if err != nil {
		return nil, err
	}
	return pinSSHInventoryCustody(ctx, root, uid, snapshot, capture)
}

func recheckSSHPinnedHelper(root *os.File, uid int, name string, file *os.File, state inventoryStamp, custody *sshConfigurationCustody) error {
	if root == nil || file == nil || custody == nil {
		return ErrInventoryClosed
	}
	if err := custody.check(); err != nil {
		return err
	}
	reader := inventoryReader{root: root, uid: uid, state: inventorySnapshot{nodes: map[string]inventoryStamp{}}}
	directory, err := reader.openDirectory(path.Dir(name))
	if err != nil || directory == nil {
		return errors.Join(ErrInventoryChanged, err)
	}
	var current, named unix.Stat_t
	err = errors.Join(unix.Fstat(int(file.Fd()), &current), unix.Fstatat(int(directory.Fd()), path.Base(name), &named, unix.AT_SYMLINK_NOFOLLOW), directory.Close())
	if err != nil || !reflect.DeepEqual(stamp(current), state) || stamp(named) != state {
		return errors.Join(ErrInventoryChanged, err)
	}
	return custody.check()
}
