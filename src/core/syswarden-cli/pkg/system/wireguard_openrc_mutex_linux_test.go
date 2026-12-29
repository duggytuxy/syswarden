//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func openRCWireGuardMutexFixture(t *testing.T) (nativeOpenRCObserver, *os.Root) {
	t.Helper()
	host := inactiveOpenRCWireGuardFixture(t)
	openRCPolicyEngineFixture(t, host)
	root, err := os.OpenRoot(host.root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := root.MkdirAll(openRCWireGuardMutexDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	return host, root
}

func TestOpenRCWireGuardMutexExcludesNativeOpenUntilExactRelease(t *testing.T) {
	host, root := openRCWireGuardMutexFixture(t)
	lease, err := acquireOpenRCWireGuardMutex(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lease.Close(); err != nil {
			t.Error(err)
		}
	})
	name := openRCWireGuardMutexDirectory + "/" + ownedOpenRCWireGuardService
	other, err := root.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := other.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("a second native descriptor acquired the live service lock", err)
	}
	if err := lease.Revalidate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := captureInactiveOpenRCWireGuard(host); err == nil {
		t.Fatal("ordinary observation ignored the held native mutex")
	}
	if _, err := captureInactiveOpenRCWireGuardWithMutex(host, lease); err != nil {
		t.Fatal("held native mutex did not bind the exact observed marker", err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("completed mutex left a native name", err)
	}
	if err := lease.Revalidate(t.Context()); err == nil {
		t.Fatal("closed mutex retained authority")
	}
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(other.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRCWireGuardMutexNeverAdoptsOrChangesExistingEntries(t *testing.T) {
	for _, kind := range []string{"regular", "symlink", "hardlink", "fifo", "directory"} {
		t.Run(kind, func(t *testing.T) {
			host, root := openRCWireGuardMutexFixture(t)
			name := openRCWireGuardMutexDirectory + "/" + ownedOpenRCWireGuardService
			var err error
			switch kind {
			case "regular", "hardlink":
				err = root.WriteFile(name, []byte("retained administrator evidence\n"), 0600)
				if err == nil && kind == "hardlink" {
					err = root.Link(name, name+".other")
				}
			case "symlink":
				err = root.Symlink("../unrelated", name)
			case "fifo":
				err = unix.Mkfifo(filepath.Join(host.root, name), 0600)
			case "directory":
				err = root.Mkdir(name, 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := root.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			lease, err := acquireOpenRCWireGuardMutex(t.Context(), host)
			if err == nil {
				if closeErr := lease.Close(); closeErr != nil {
					t.Error(closeErr)
				}
				t.Fatal("existing native name was adopted")
			}
			after, err := root.Lstat(name)
			if err != nil || !sameWireGuardDefinitionIdentity(before, after) {
				t.Fatal("refusal changed existing evidence", err)
			}
		})
	}
}

func TestOpenRCWireGuardMutexPreservesSubstitutionAndRefusesLostCustody(t *testing.T) {
	for _, change := range []string{"replace", "parent", "write", "mode", "link", "cancel"} {
		t.Run(change, func(t *testing.T) {
			host, root := openRCWireGuardMutexFixture(t)
			lease, err := acquireOpenRCWireGuardMutex(t.Context(), host)
			if err != nil {
				t.Fatal(err)
			}
			name := openRCWireGuardMutexDirectory + "/" + ownedOpenRCWireGuardService
			ctx := t.Context()
			switch change {
			case "replace":
				err = root.Rename(name, name+".original")
				if err == nil {
					err = root.WriteFile(name, []byte("preserve replacement\n"), 0600)
				}
			case "parent":
				err = root.Rename(openRCWireGuardMutexDirectory, openRCWireGuardMutexDirectory+".original")
				if err == nil {
					err = root.Mkdir(openRCWireGuardMutexDirectory, 0700)
				}
				if err == nil {
					err = root.WriteFile(name, []byte("preserve replacement\n"), 0600)
				}
			case "write":
				err = root.WriteFile(name, []byte("preserve changed entry\n"), 0600)
			case "mode":
				err = root.Chmod(name, 0640) // #nosec G302 -- [0640] Change the mutex to group-readable to exercise loss of custody over its mode.
			case "link":
				err = root.Link(name, name+".other")
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := lease.Revalidate(ctx); err == nil {
				t.Fatal("changed mutex retained authority")
			}
			err = lease.Close()
			if change == "cancel" {
				if err != nil {
					t.Fatal("cancelled request prevented exact release", err)
				}
			} else {
				if err == nil {
					t.Fatal("changed custody was silently released")
				}
				if _, err := root.Lstat(name); err != nil {
					t.Fatal("ambiguous entry was removed", err)
				}
			}
			if err := lease.Close(); err != nil {
				t.Fatal("second close was not idempotent", err)
			}
		})
	}
}
