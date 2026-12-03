//go:build linux

package system

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

func TestDeclaredStandaloneFinalizationKeepsOriginalBarrier(t *testing.T) {
	for _, cut := range []string{"after-rename", "after-state-removal"} {
		for _, change := range []string{"none", "both-locations", "copied-receipt", "partial-retirement", "changed-authority", "late-replacement", "resurrected-executable", "replaced-directory"} {
			t.Run(cut+"/"+change, func(t *testing.T) {
				active, uid, gid := testRemovalTombstonePath(t)
				state := filepath.Dir(active)
				fixture := filepath.Dir(state)
				final := removalFinalizingPathFor(active)
				if err := ensureRemovalTombstoneAt(active, uid, gid); err != nil {
					t.Fatal(err)
				}
				// Pin the original directory so that the synthetic dev/inode generation
				// remains distinct across the interrupted rmdir and a later mkdir.
				originalDirectory, err := openSystemTestFileAt(fixture, filepath.Base(state), os.O_RDONLY|unix.O_DIRECTORY, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer originalDirectory.Close()
				receipt := "independently verified original applied decision"
				digest := sha256.Sum256([]byte(receipt))
				allowed := true
				verify := func(f *os.File, check func() error) (string, error) {
					if !allowed {
						return "", errors.New("changed original administrator decision")
					}
					if err := check(); err != nil {
						return "", err
					}
					return hex.EncodeToString(digest[:]), nil
				}
				// Filesystem-independent identities keep these fault boundaries
				// exercised on test runners that cannot export filesystem handles.
				generation := func(f *os.File) (config.APKHookFileGeneration, error) {
					var s unix.Stat_t
					if err := unix.Fstat(int(f.Fd()), &s); err != nil {
						return config.APKHookFileGeneration{}, err
					}
					d := sha256.Sum256([]byte(fmt.Sprintf("%d:%d", s.Dev, s.Ino)))
					return config.APKHookFileGeneration{HandleSHA256: hex.EncodeToString(d[:]), BirthSeconds: 1}, nil
				}
				const executableName = "retired-executable"
				exe := filepath.Join(fixture, executableName)
				run := func(resume bool, hook func(string)) error {
					return finalizeStandaloneTerminalAt(active, uid, gid, []string{exe}, resume, verify, generation, hook)
				}
				func() {
					defer func() {
						if recover() != cut {
							t.Fatal("terminal cut did not fire")
						}
					}()
					if err := run(false, func(point string) {
						if point == cut {
							panic(cut)
						}
					}); err != nil {
						t.Fatal(err)
					}
				}()
				original, err := os.Stat(final)
				if err != nil {
					t.Fatal(err)
				}
				none := func(string) {}
				replacement := func() {
					// Copy exact bytes and the complete terminal attribute onto a new inode.
					payload, err := readSystemTestFileAt(fixture, removalFinalizingName)
					if err != nil {
						t.Fatal(err)
					}
					var buf [4096]byte
					n, err := unix.Getxattr(final, standaloneTerminalAttribute, buf[:])
					if err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(final, final+".original"); err != nil {
						t.Fatal(err)
					}
					if err := writeSystemTestFileAt(fixture, removalFinalizingName, payload, 0600); err != nil {
						t.Fatal(err)
					}
					if err := unix.Setxattr(final, standaloneTerminalAttribute, buf[:n], unix.XATTR_CREATE); err != nil {
						t.Fatal(err)
					}
				}
				switch change {
				case "both-locations":
					if err := ensureRemovalTombstoneAt(active, uid, gid); err != nil {
						t.Fatal(err)
					}
				case "partial-retirement":
					if err := os.MkdirAll(state, 0700); err != nil {
						t.Fatal(err)
					}
					if err := writeSystemTestFileAt(state, ".activation-retirement.json", []byte("original partial retirement"), 0600); err != nil {
						t.Fatal(err)
					}
				case "changed-authority":
					allowed = false
				case "copied-receipt":
					replacement()
				case "late-replacement":
					none = func(point string) {
						if point == "before-marker-removal" {
							replacement()
						}
					}
				case "resurrected-executable":
					if err := writeSystemTestFileAt(fixture, executableName, []byte("retained"), 0700); err != nil {
						t.Fatal(err)
					}
				case "replaced-directory":
					if cut == "after-rename" {
						if err := os.Rename(state, state+".original"); err != nil {
							t.Fatal(err)
						}
					}
					if err := os.Mkdir(state, 0700); err != nil {
						t.Fatal(err)
					}
				}
				err = run(true, none)
				if change == "none" {
					if err != nil {
						t.Fatal(err)
					}
					for _, p := range []string{final, state, active} {
						if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
							t.Fatalf("residual %s: %v", p, err)
						}
					}
				} else {
					if err == nil {
						t.Fatal("unauthorized finalization succeeded")
					}
					kept, err := os.Stat(final)
					if err != nil {
						t.Fatal(err)
					}
					if change == "copied-receipt" || change == "late-replacement" {
						moved, err := os.Stat(final + ".original")
						if err != nil || !os.SameFile(original, moved) || os.SameFile(original, kept) {
							t.Fatal("lost original or substituted generation", err)
						}
					} else if !os.SameFile(original, kept) {
						t.Fatal("original terminal marker changed")
					}
					if change != "both-locations" {
						if _, err := os.Lstat(active); !errors.Is(err, os.ErrNotExist) {
							t.Fatal("retry created another active marker", err)
						}
					}
					if change == "partial-retirement" {
						raw, err := readSystemTestFileAt(state, ".activation-retirement.json")
						if err != nil || string(raw) != "original partial retirement" {
							t.Fatal("partial recovery state changed", err)
						}
					}
				}
			})
		}
	}
}
