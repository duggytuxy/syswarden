//go:build linux

package sshpolicy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Read leases prevent a selected inode from acquiring a writer unnoticed.
// The directory event queue catches path and Include-membership replacements,
// including changes restored between snapshots. Neither mechanism protects
// against a hostile kernel, root storage mutation, or unsupported filesystems.
// The caller must separately retain the daemon's mount-event fence.
type sshConfigurationCustody struct {
	mu     sync.Mutex
	events *os.File
	files  []*os.File
	leases []*os.File
	failed error
}

func pinSSHConfigurationCustody(ctx context.Context, root *os.File, uid int, expected inventorySnapshot) (*sshConfigurationCustody, error) {
	return pinSSHInventoryCustody(ctx, root, uid, expected, func() (inventorySnapshot, error) { return collectInventory(root, uid) })
}

// The private reader is fixed by a configuration or qualified-build opener.
// Callers cannot select monitored paths or replace an observed interval.
func pinSSHInventoryCustody(ctx context.Context, root *os.File, uid int, expected inventorySnapshot, read func() (inventorySnapshot, error)) (_ *sshConfigurationCustody, err error) {
	if ctx == nil || root == nil || uid < 0 || read == nil || len(expected.nodes) == 0 || len(expected.nodes) > MaxInventoryNodes || len(expected.files) == 0 {
		return nil, ErrInventoryUnsafe
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	custody := &sshConfigurationCustody{events: os.NewFile(uintptr(fd), "ssh-configuration-events")}
	defer func() {
		if err != nil {
			err = errors.Join(err, custody.Close())
		}
	}()
	names := make([]string, 0, len(expected.nodes))
	for name, node := range expected.nodes {
		if node.exists && node.mode&unix.S_IFMT != unix.S_IFLNK {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		relative := strings.TrimPrefix(name, "/")
		if name == "/" {
			relative = "."
		}
		if relative == "" || !strings.HasPrefix(name, "/") {
			return nil, ErrInventoryUnsafe
		}
		opened, err := unix.Openat2(int(root.Fd()), relative, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			return nil, err
		}
		file := os.NewFile(uintptr(opened), "ssh-configuration-custody")
		custody.files = append(custody.files, file)
		var state unix.Stat_t
		var fs unix.Statfs_t
		if err := errors.Join(unix.Fstat(opened, &state), unix.Fstatfs(opened, &fs)); err != nil || stamp(state) != expected.nodes[name] {
			return nil, errors.Join(ErrInventoryChanged, err)
		}
		switch fs.Type {
		case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC:
		default:
			return nil, errors.New("SSH configuration custody requires a qualified local filesystem")
		}
		kind := state.Mode & unix.S_IFMT
		if kind != unix.S_IFREG && kind != unix.S_IFDIR {
			return nil, ErrInventoryUnsafe
		}
		mask := uint32(unix.IN_ATTRIB | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MODIFY | unix.IN_CLOSE_WRITE)
		if kind == unix.S_IFDIR {
			mask |= unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO
		}
		// The only symlink followed here is our own retained descriptor reference.
		// There is no caller-supplied path, descriptor reuse or namespace traversal.
		if _, err := unix.InotifyAddWatch(fd, fmt.Sprintf("/proc/self/fd/%d", opened), mask|unix.IN_MASK_CREATE); err != nil {
			return nil, err
		}
		if kind == unix.S_IFREG {
			if _, exists := expected.files[name]; !exists {
				return nil, ErrInventoryUnsafe
			}
			if _, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_RDLCK); err != nil {
				return nil, err
			}
			custody.leases = append(custody.leases, file)
			// Poll the lease state directly. Do not install process-wide handlers or
			// depend on SIGIO delivery, which can be coalesced. No signal recipient
			// remains after this file-specific owner reset. A break is still visible
			// immediately through F_GETLEASE, including an O_NONBLOCK writer refusal.
			if _, err := unix.FcntlInt(file.Fd(), unix.F_SETOWN, 0); err != nil {
				return nil, err
			}
			owner, err := unix.FcntlInt(file.Fd(), unix.F_GETOWN, 0)
			if err != nil || owner != 0 {
				return nil, errors.Join(ErrInventoryUnsafe, err)
			}
		}
	}
	current, err := read()
	if err != nil || !reflect.DeepEqual(current, expected) {
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	if err := errors.Join(ctx.Err(), custody.check()); err != nil {
		return nil, err
	}
	return custody, nil
}

func (c *sshConfigurationCustody) check() error {
	if c == nil {
		return ErrInventoryClosed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.events == nil || len(c.files) == 0 || len(c.leases) == 0 {
		return ErrInventoryClosed
	}
	if c.failed != nil {
		return c.failed
	}
	for _, file := range c.leases {
		lease, err := unix.FcntlInt(file.Fd(), unix.F_GETLEASE, 0)
		if err != nil || lease != unix.F_RDLCK {
			c.failed = errors.Join(ErrInventoryChanged, err)
			return c.failed
		}
	}
	var events [4096]byte
	n, err := unix.Read(int(c.events.Fd()), events[:])
	// Every requested event, overflow, watch removal or unexpected read result
	// poisons custody. Never reopen a watch or drain a notification as recovery.
	if n != -1 || !errors.Is(err, unix.EAGAIN) {
		c.failed = errors.Join(ErrInventoryChanged, err)
		return c.failed
	}
	return nil
}

func (c *sshConfigurationCustody) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var result error
	for _, file := range c.leases {
		_, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_UNLCK)
		result = errors.Join(result, err)
	}
	c.leases = nil
	for _, file := range c.files {
		result = errors.Join(result, file.Close())
	}
	c.files = nil
	if c.events != nil {
		result = errors.Join(result, c.events.Close())
		c.events = nil
	}
	return result
}
