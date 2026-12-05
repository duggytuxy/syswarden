//go:build linux

package sshpolicy

import (
	"bytes"
	"errors"
	"io"
	"os"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

var isolatedSSHVMClientKey struct {
	sync.Mutex
	data []byte
}

// VM controllers retain the synthetic authentication key only in the fixture
// process. The target executable receives no private-key path, bytes or seed.
// Older namespace fixtures keep their independently bounded existing setup.
func isolatedSSHFixtureClientKey(t *testing.T) ([]byte, error) {
	t.Helper()
	const name = "/run/syswarden-ssh-native-oracle/client"
	if os.Getenv("SYSWARDEN_SSH_ISOLATED_VM_ORACLE_TEST") != "1" {
		return os.ReadFile(name)
	}
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	isolatedSSHVMClientKey.Lock()
	defer isolatedSSHVMClientKey.Unlock()
	if isolatedSSHVMClientKey.data != nil {
		return bytes.Clone(isolatedSSHVMClientKey.data), nil
	}
	fd, err := unix.Open(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "synthetic-controller-client-key")
	defer file.Close()
	var before, after, named unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return nil, err
	}
	if before.Uid != 0 || before.Gid != 0 || before.Mode != unix.S_IFREG|0600 || before.Nlink != 1 || before.Size < 1 || before.Size > 64<<10 {
		return nil, ErrInventoryUnsafe
	}
	wire, err := io.ReadAll(io.LimitReader(file, 64<<10+1))
	if err != nil || int64(len(wire)) != before.Size {
		clear(wire)
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	if err := errors.Join(unix.Fstat(fd, &after), unix.Lstat(name, &named)); err != nil || stamp(before) != stamp(after) || stamp(before) != stamp(named) {
		clear(wire)
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	if err := os.Remove(name); err != nil {
		clear(wire)
		return nil, err
	}
	directory, err := os.Open("/run/syswarden-ssh-native-oracle")
	if err != nil {
		clear(wire)
		return nil, err
	}
	if err := errors.Join(directory.Sync(), directory.Close()); err != nil {
		clear(wire)
		return nil, err
	}
	isolatedSSHVMClientKey.data = wire
	t.Cleanup(func() {
		isolatedSSHVMClientKey.Lock()
		defer isolatedSSHVMClientKey.Unlock()
		clear(isolatedSSHVMClientKey.data)
		isolatedSSHVMClientKey.data = nil
	})
	return bytes.Clone(wire), nil
}
