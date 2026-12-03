//go:build linux

package config

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLegacyCompletionRemovalStopsOnlyForTheAuthenticatedPendingIntent(t *testing.T) {
	for _, state := range []string{"absent", "administrator", "other-approval", "wrong-directory", "unsealed", "copied-seal", "pending"} {
		t.Run(state, func(t *testing.T) {
			dir := t.TempDir()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			})
			held, err := root.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			generation, err := LegacyCompletionDirectoryGeneration(held)
			if closeErr := held.Close(); err != nil || closeErr != nil {
				t.Fatal(err, closeErr)
			}
			hash := activationDigest([]byte("fixture"))
			if state == "wrong-directory" {
				generation = hash
			}
			raw, err := json.Marshal(struct {
				Schema, Operation string
				LegacyCompletion  LegacyCompletionDecision
			}{"syswarden-command-activation-plan-v2", "install", LegacyCompletionDecision{Disposition: "remove", GenerationSHA256: hash, StateSHA256: generation, DirectorySHA256: hash, MovedSHA256: hash}})
			if err != nil {
				t.Fatal(err)
			}
			digest := activationDigest(raw)
			if state == "administrator" {
				raw = []byte("administrator\n")
			}
			if state != "absent" {
				if err := root.WriteFile(LegacyCompletionIntentName, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if state == "pending" || state == "other-approval" || state == "wrong-directory" {
				file, err := root.OpenFile(LegacyCompletionIntentName, os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				sealErr := SealLegacyCompletionIntent(file, digest)
				if err := errors.Join(sealErr, file.Close()); err != nil {
					t.Fatal(err)
				}
			}
			if state == "copied-seal" {
				// An administrator restoring a copy, including its xattr, does not
				// create product publication provenance for the new inode.
				if err := root.WriteFile("prior", raw, 0600); err != nil {
					t.Fatal(err)
				}
				prior, err := root.OpenFile("prior", os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				err = SealLegacyCompletionIntent(prior, digest)
				var marker [32]byte
				n, readErr := unix.Fgetxattr(int(prior.Fd()), completionIntentOrigin, marker[:])
				if closeErr := prior.Close(); err != nil || readErr != nil || closeErr != nil || n != len(marker) {
					t.Fatal(err, readErr, closeErr)
				}
				clone, err := root.OpenFile(LegacyCompletionIntentName, os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				copyErr := unix.Fsetxattr(int(clone.Fd()), completionIntentOrigin, marker[:], unix.XATTR_CREATE)
				if err := errors.Join(copyErr, clone.Close()); err != nil {
					t.Fatal(err)
				}
			}
			uid, err := activationOwnerUID(int64(os.Geteuid()))
			if err != nil {
				t.Fatal(err)
			}
			readApproval := false
			err = inspectCompletionRemoval(root, uid, func() (string, error) {
				readApproval = true
				if state == "other-approval" {
					return hash, nil
				}
				return digest, nil
			}, completionObservations())
			if (err != nil) != (state == "pending" || state == "wrong-directory") || readApproval != (state == "pending" || state == "other-approval" || state == "wrong-directory") {
				t.Fatal("incorrect removal disposition", state, readApproval, err)
			}
			if state == "pending" {
				for _, point := range []string{"read", "identity", "seal", "generation", "approval"} {
					t.Run(point, func(t *testing.T) {
						ops := completionObservations()
						origin := func() (string, error) { return digest, nil }
						switch point {
						case "read":
							ops.read = func(*os.Root, string, uint32, int64) ([]byte, activationFileIdentity, error) {
								return nil, activationFileIdentity{}, unix.EIO
							}
						case "identity":
							ops.stat = func(*os.File) (os.FileInfo, error) { return nil, unix.EIO }
						case "seal":
							ops.seal = func(*os.File, string) error { return unix.EIO }
						case "generation":
							ops.generation = func(*os.File) (string, error) { return "", unix.EIO }
						case "approval":
							origin = func() (string, error) { return "", unix.EIO }
						}
						if err := inspectCompletionRemoval(root, uid, origin, ops); !errors.Is(err, unix.EIO) {
							t.Fatal("incomplete observation authorized retirement", point, err)
						}
					})
				}
			}
			if state != "absent" {
				after, err := root.ReadFile(LegacyCompletionIntentName)
				if err != nil || string(after) != string(raw) {
					t.Fatal("removal preflight changed unrelated bytes", err)
				}
			} else {
				list, err := os.ReadDir(dir)
				if err != nil || len(list) != 0 {
					t.Fatal("removal preflight created state", err)
				}
			}
		})
	}
}
