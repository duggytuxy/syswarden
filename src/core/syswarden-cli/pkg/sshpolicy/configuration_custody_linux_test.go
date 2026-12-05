//go:build linux

package sshpolicy

import (
	"context"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func sshConfigurationCustodyFixture(t *testing.T) (*inventoryFixture, *sshConfigurationCustody) {
	t.Helper()
	f := newInventoryFixture(t, includeDropIns+"AllowTcpForwarding yes\n")
	snapshot, err := collectInventory(f.root, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	custody, err := pinSSHConfigurationCustody(t.Context(), f.root, os.Geteuid(), snapshot)
	if err != nil {
		t.Fatal("configuration custody unavailable in local fixture", err)
	}
	t.Cleanup(func() { _ = custody.Close() })
	return f, custody
}

func TestSSHConfigurationCustodyReadersAndClose(t *testing.T) {
	f, custody := sshConfigurationCustodyFixture(t)
	if _, err := os.ReadFile(f.path(MainPath)); err != nil {
		t.Fatal("read lease prevented parser access", err)
	}
	if err := custody.check(); err != nil {
		t.Fatal(err)
	}
	descriptors := make([]uintptr, 0, len(custody.files)+1)
	descriptors = append(descriptors, custody.events.Fd())
	for _, file := range custody.files {
		descriptors = append(descriptors, file.Fd())
		flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("custody descriptor can escape into a child", err)
		}
	}
	for _, file := range custody.leases {
		owner, err := unix.FcntlInt(file.Fd(), unix.F_GETOWN, 0)
		if err != nil || owner != 0 {
			t.Fatal("custody retained a signal recipient", err)
		}
	}
	if err := custody.Close(); err != nil || custody.Close() != nil || custody.check() == nil {
		t.Fatal("custody close failed", err)
	}
	for _, fd := range descriptors {
		if _, err := unix.FcntlInt(fd, unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Fatal("custody descriptor leaked", fd, err)
		}
	}
	fd, err := unix.Open(f.path(MainPath), unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal("closing custody left a writer blocked", err)
	}
	_ = unix.Close(fd)
}

func TestSSHConfigurationCustodyWriterBreakIsPermanent(t *testing.T) {
	f, custody := sshConfigurationCustodyFixture(t)
	fd, err := unix.Open(f.path(MainPath), unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if fd >= 0 {
		_ = unix.Close(fd)
	}
	if !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("read custody allowed a writer", err)
	}
	for range 2 {
		if !errors.Is(custody.check(), ErrInventoryChanged) {
			t.Fatal("writer break was cleared")
		}
	}
	if err := custody.Close(); err != nil {
		t.Fatal(err)
	}
	fd, err = unix.Open(f.path(MainPath), unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal("refusal failed to release administrator writer", err)
	}
	_ = unix.Close(fd)
}

func TestSSHConfigurationCustodyRefusesExistingWriterAndMapping(t *testing.T) {
	for _, mapped := range []bool{false, true} {
		t.Run(map[bool]string{false: "writer", true: "mapping"}[mapped], func(t *testing.T) {
			f := newInventoryFixture(t, includeDropIns+"AllowTcpForwarding yes\n")
			file, err := os.OpenFile(f.path(MainPath), os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if mapped {
				data, err := unix.Mmap(int(file.Fd()), 0, 1, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := unix.Munmap(data); err != nil {
						t.Error(err)
					}
				}()
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
			}
			snapshot, err := collectInventory(f.root, os.Geteuid())
			if err != nil {
				t.Fatal(err)
			}
			custody, err := pinSSHConfigurationCustody(t.Context(), f.root, os.Geteuid(), snapshot)
			if custody != nil {
				_ = custody.Close()
			}
			if err == nil || custody != nil {
				t.Fatal("existing writer or writable mapping accepted")
			}
		})
	}
}

func TestSSHConfigurationCustodyDirectoryAndMetadataABA(t *testing.T) {
	for _, scenario := range []string{"rename", "negative-include", "metadata"} {
		t.Run(scenario, func(t *testing.T) {
			f, custody := sshConfigurationCustodyFixture(t)
			switch scenario {
			case "rename":
				if err := os.Rename(f.path(MainPath), f.path(MainPath+".moved")); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(f.path(MainPath+".moved"), f.path(MainPath)); err != nil {
					t.Fatal(err)
				}
			case "negative-include":
				f.write(DropInPath, "AllowTcpForwarding no\n")
				if err := os.Remove(f.path(DropInPath)); err != nil {
					t.Fatal(err)
				}
			case "metadata":
				if err := os.Chmod(f.path(MainPath), 0400); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(f.path(MainPath), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if !errors.Is(custody.check(), ErrInventoryChanged) {
					t.Fatal("transient configuration mutation accepted")
				}
			}
		})
	}
}

func TestSSHConfigurationCustodyCancellationAndUnsafeInputs(t *testing.T) {
	f := newInventoryFixture(t, includeDropIns)
	snapshot, err := collectInventory(f.root, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if custody, err := pinSSHConfigurationCustody(ctx, f.root, os.Geteuid(), snapshot); custody != nil || !errors.Is(err, context.Canceled) {
		t.Fatal(custody, err)
	}
	var absent *sshConfigurationCustody
	if absent.check() == nil || absent.Close() != nil {
		t.Fatal("nil custody accepted")
	}
	//nolint:staticcheck // Deliberately verify refusal of an absent caller context.
	if custody, err := pinSSHConfigurationCustody(nil, f.root, os.Geteuid(), snapshot); custody != nil || err == nil {
		t.Fatal("nil context accepted")
	}
}
