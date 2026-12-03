//go:build linux

package sshpolicy

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// This is a private executable-link check fixture, not a procfs/process binder.
// Production attaches borrowed custody only after its initial full-image check.
func TestSSHProcessExecutableCustodyCannotSurviveLostEvidence(t *testing.T) {
	for _, scenario := range []string{"stable", "lease-loss", "same-inode-content", "event-channel-loss", "overflow", "watch-removal", "closed"} {
		t.Run(scenario, func(t *testing.T) {
			f := sshResourcesFixture(t)
			r, err := ownSSHProcessResources(t.Context(), sshResourcesRoot(t, f), os.Geteuid(), true)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			directory := t.TempDir()
			if err := os.Symlink(f.path("/usr/bin/sshd"), filepath.Join(directory, "exe")); err != nil {
				t.Fatal(err)
			}
			proc, err := os.Open(directory) // #nosec G304 -- The directory is created by t.TempDir and contains only the synthetic executable-link fixture.
			if err != nil {
				t.Fatal(err)
			}
			defer proc.Close()
			binding := &sshProcessBinding{proc: proc, executable: r.daemon.state, digest: r.daemon.digest}
			if err := binding.checkExecutable(); err != nil {
				t.Fatal("initial full-image check", err)
			}
			binding.digest = "wrong initial digest"
			if binding.checkExecutable() == nil {
				t.Fatal("initial check bypassed image digest")
			}
			binding.digest = r.daemon.digest
			binding.imageCustody = r.imageCustody
			if err := binding.checkExecutable(); err != nil {
				t.Fatal("held-image check", err)
			}
			custody := r.imageCustody
			switch scenario {
			case "lease-loss", "same-inode-content":
				found := false
				for _, file := range custody.leases {
					var state unix.Stat_t
					if err := unix.Fstat(int(file.Fd()), &state); err != nil {
						t.Fatal(err)
					}
					if stamp(state) == r.daemon.state {
						if _, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_UNLCK); err != nil {
							t.Fatal(err)
						}
						found = true
					}
				}
				if !found {
					t.Fatal("fixture lacks the executable lease")
				}
				if scenario == "same-inode-content" {
					data, err := os.ReadFile(f.path("/usr/bin/sshd"))
					if err != nil {
						t.Fatal(err)
					}
					data[len(data)-1] ^= 1
					writer, err := os.OpenFile(f.path("/usr/bin/sshd"), os.O_WRONLY, 0)
					if err != nil {
						t.Fatal(err)
					}
					_, writeErr := writer.WriteAt(data, 0)
					if err := errors.Join(writeErr, writer.Close()); err != nil {
						t.Fatal(err)
					}
					var state unix.Stat_t
					if err := unix.Fstat(int(r.daemon.file.Fd()), &state); err != nil || state.Ino != r.daemon.state.ino || state.Size != r.daemon.state.size {
						t.Fatal("fixture did not preserve inode and length", err)
					}
				}
			case "event-channel-loss":
				if err := custody.events.Close(); err != nil {
					t.Fatal(err)
				}
			case "overflow", "watch-removal":
				// Replay the exact kernel notification encoding on a private
				// nonblocking descriptor. Every event must poison custody,
				// including lost queue entries and a removed watch.
				var descriptors [2]int
				if err := unix.Pipe2(descriptors[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
					t.Fatal(err)
				}
				reader := os.NewFile(uintptr(descriptors[0]), "synthetic-custody-notification")
				writer := os.NewFile(uintptr(descriptors[1]), "synthetic-custody-writer")
				defer writer.Close()
				event := make([]byte, unix.SizeofInotifyEvent)
				binary.NativeEndian.PutUint32(event[:4], ^uint32(0))
				mask := uint32(unix.IN_Q_OVERFLOW)
				if scenario == "watch-removal" {
					mask = unix.IN_IGNORED
				}
				binary.NativeEndian.PutUint32(event[4:8], mask)
				if _, err := writer.Write(event); err != nil {
					t.Fatal(err)
				}
				if err := custody.events.Close(); err != nil {
					t.Fatal(err)
				}
				custody.events = reader
			case "closed":
				if err := custody.Close(); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				err := binding.checkExecutable()
				if scenario == "stable" {
					if err != nil {
						t.Fatal(err)
					}
				} else if !errors.Is(err, ErrInventoryChanged) && !errors.Is(err, ErrInventoryClosed) {
					t.Fatal("executable shortcut survived lost custody", err)
				}
			}
		})
	}
}
