//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These are actual exclusively created temporary files and an original flock.
// They exercise cleanup mechanics, not native generation or retirement authority.
func apkFirstHookCleanupFixture(t *testing.T, partial string) *apkRemovalFirstHookKeeper {
	t.Helper()
	host, makeErr := os.MkdirTemp(os.TempDir(), "fh-")
	if makeErr != nil {
		t.Fatal(makeErr)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(host); err != nil {
			t.Error(err)
		}
	})
	runtimeParent := filepath.Join(host, "r")
	runtimeRoot := filepath.Join(runtimeParent, "h")
	gateRoot := filepath.Join(host, "g")
	for _, name := range []string{runtimeRoot, gateRoot} {
		if err := os.MkdirAll(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	f := &apkRemovalFirstHookKeeper{rootCreated: true}
	f.owner = f
	var err error
	f.runtimeParent, err = openExistingPinnedServiceDirectory(runtimeParent)
	if err != nil {
		t.Fatal(err)
	}
	f.directory, err = openExistingPinnedServiceDirectory(runtimeRoot)
	if err != nil {
		t.Fatal(err)
	}
	f.gateDirectory, err = openExistingPinnedServiceDirectory(gateRoot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if f.listener != nil {
			_ = f.listener.Close()
		}
		for _, file := range []*os.File{f.gate, f.bindingFile, f.lockReference} {
			if file != nil {
				_ = file.Close()
			}
		}
		for _, d := range []*pinnedServiceDirectory{f.runtimeParent, f.directory, f.gateDirectory} {
			_ = d.file.Close()
			_ = d.root.Close()
		}
	})
	lock, err := openSystemTestFileAt(host, "original.lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.FcntlInt(lock.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.lockReference = os.NewFile(uintptr(fd), "original-lock-reference")
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if partial == "root" {
		return f
	}
	f.listener, err = net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(runtimeRoot, "hook.sock"), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	f.listener.SetUnlinkOnClose(false)
	info, err := f.directory.root.Lstat("hook.sock")
	if err != nil {
		t.Fatal(err)
	}
	f.socketIdentity = apkTransitionStat(info.Sys().(*syscall.Stat_t))
	if partial == "socket" {
		return f
	}
	f.gate, err = f.gateDirectory.root.OpenFile(apkRemovalGateName, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	f.gateCreated = true
	if _, err := f.gate.Write([]byte("partial original gate\n")); err != nil {
		t.Fatal(err)
	}
	info, err = f.gate.Stat()
	if err != nil {
		t.Fatal(err)
	}
	f.gateIdentity = apkTransitionStat(info.Sys().(*syscall.Stat_t))
	if partial == "gate" {
		return f
	}
	f.bindingFile, err = f.directory.root.OpenFile("binding.json", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.bindingFile.Write([]byte("partial original binding\n")); err != nil {
		t.Fatal(err)
	}
	info, err = f.bindingFile.Stat()
	if err != nil {
		t.Fatal(err)
	}
	f.bindingIdentity = apkTransitionStat(info.Sys().(*syscall.Stat_t))
	return f
}
func TestAPKRemovalFirstHookCleanupPartialPublication(t *testing.T) {
	for _, phase := range []string{"root", "socket", "gate", "binding"} {
		t.Run(phase, func(t *testing.T) {
			f := apkFirstHookCleanupFixture(t, phase)
			if err := f.closeOwnedNames(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !f.rootRemoved {
				t.Fatal("original empty runtime root remains")
			}
			if _, err := os.Lstat(f.directory.root.Name()); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("runtime name remains", err)
			}
			if _, err := f.gateDirectory.root.Lstat(apkRemovalGateName); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("gate name remains", err)
			}
			if err := f.closeOwnedNames(t.Context()); err != nil {
				t.Fatal("completed original cleanup cannot settle again", err)
			}
		})
	}
}
func TestAPKRemovalFirstHookCleanupPreservesSubstitutionAndOriginalLock(t *testing.T) {
	f := apkFirstHookCleanupFixture(t, "binding")
	// Preserve the original gate inode under an unrelated name and substitute a
	// different object. Cleanup can finish socket/binding, but never this gate.
	if err := os.Rename(filepath.Join(f.gateDirectory.root.Name(), apkRemovalGateName), filepath.Join(f.gateDirectory.root.Name(), "original-held")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.gateDirectory.root.Name(), apkRemovalGateName), []byte("foreign\n"), 0600); err != nil {
		t.Fatal(err)
	}
	err := f.closeOwnedNames(t.Context())
	if err == nil || !strings.Contains(err.Error(), "changed original cleanup object") || !f.socketRemoved || !f.bindingRemoved || f.gateRemoved || f.rootRemoved {
		t.Fatal("middle cleanup did not retain exact progress and foreign gate", err)
	}
	other, err := openSystemTestFileAt(filepath.Dir(f.runtimeParent.root.Name()), "original.lock", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("original OFD released while foreign gate retained", err)
	}
	if err := f.closeOwnedNames(t.Context()); err == nil || !strings.Contains(err.Error(), "changed original cleanup object") {
		t.Fatal("retry adopted substitution or lost previous progress", err)
	}
	// The already observed conflict survives restoration of the original name,
	// even on a filesystem that reports the same ctime for both renames.
	if err := os.Remove(filepath.Join(f.gateDirectory.root.Name(), apkRemovalGateName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(f.gateDirectory.root.Name(), "original-held"), filepath.Join(f.gateDirectory.root.Name(), apkRemovalGateName)); err != nil {
		t.Fatal(err)
	}
	if err := f.closeOwnedNames(t.Context()); !errors.Is(err, errAPKFirstHookCleanupConflict) || !f.cleanupConflict || f.gateRemoved {
		t.Fatal("original keeper retried a confirmed identity conflict", err)
	}
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("original lock custody lost after the confirmed conflict", err)
	}
}
func TestAPKRemovalFirstHookCleanupRetryAfterCompletedPrefix(t *testing.T) {
	f := apkFirstHookCleanupFixture(t, "binding")
	// Simulate an acknowledged unlink followed by a failed parent sync. These are
	// the exact in-memory progress transitions made only after successful unlink.
	if err := f.listener.Close(); err != nil {
		t.Fatal(err)
	}
	f.listener = nil
	if err := f.directory.root.Remove("hook.sock"); err != nil {
		t.Fatal(err)
	}
	f.socketRemoved = true
	if err := f.closeOwnedNames(t.Context()); err != nil {
		t.Fatal("remaining original cleanup failed", err)
	}
	if !f.bindingRemoved || !f.gateRemoved || !f.rootRemoved {
		t.Fatal("remaining cleanup did not finish")
	}
	other, err := os.OpenFile(filepath.Join(filepath.Dir(f.runtimeParent.root.Name()), "original.lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("namespace cleanup implicitly unlocked original OFD", err)
	}
	if err := f.lockReference.Close(); err != nil {
		t.Fatal(err)
	}
	f.lockReference = nil
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal("last original reference did not close after gate absence", err)
	}
}
func TestAPKRemovalFirstHookCleanupRequiresReapedOriginalOwners(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var absent *apkRemovalFirstHookKeeper
	if err := absent.closeAfterReaping(ctx, nil); err != nil {
		t.Fatal(err)
	}
	owner := &apkRemovalFirstHookKeeper{}
	owner.owner = owner
	for _, f := range []*apkRemovalFirstHookKeeper{{}, owner, {owner: owner}} {
		if err := f.closeAfterReaping(ctx, &apkRemovalConsumerCustody{}); err == nil {
			t.Fatal("data supplied native reaping authority")
		}
	}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if err := owner.closeOwnedNames(canceled); err == nil {
		t.Fatal("canceled cleanup mutated names")
	}
}

func TestAPKRemovalFirstHookCleanupRefusesRecreatedNames(t *testing.T) {
	for _, kind := range []string{"gate", "root", "socket"} {
		t.Run(kind, func(t *testing.T) {
			f := apkFirstHookCleanupFixture(t, "binding")
			if kind == "socket" {
				if err := f.listener.Close(); err != nil {
					t.Fatal(err)
				}
				f.listener = nil
				if err := f.directory.root.Remove("hook.sock"); err != nil {
					t.Fatal(err)
				}
				f.socketRemoved = true
				if err := os.WriteFile(filepath.Join(f.directory.root.Name(), "hook.sock"), []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := f.closeOwnedNames(t.Context()); err != nil {
					t.Fatal(err)
				}
				if kind == "root" {
					if err := os.Mkdir(f.directory.root.Name(), 0700); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.WriteFile(filepath.Join(f.gateDirectory.root.Name(), apkRemovalGateName), []byte("foreign"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := f.closeOwnedNames(t.Context()); err == nil {
				t.Fatal("recreated name accepted by original cleanup progress")
			}
			if f.lockReference == nil {
				t.Fatal("original lock was discarded")
			}
		})
	}
}
