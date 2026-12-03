//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Complete sweeps must still reject retained-evidence changes between atomic
// publications after live-custody callbacks stop recursively hashing payloads.
func TestAPKHostRestorationResumedEvidenceChangeStopsPublication(t *testing.T) {
	for _, kind := range []string{"role-receipt-replacement", "retained-payload", "retained-host", "unexpected-leaf"} {
		t.Run(kind, func(t *testing.T) {
			f, bridge := apkHostRecoveryBridgeFixture(t, false)
			if _, err := bridge.BeginHostRestoration(t.Context(), f.original.keys, func(context.Context) error { return nil }); err != nil {
				t.Fatal(err)
			}
			digest, journalPath := f.journal.digest, f.journal.path
			original, err := readSystemTestFileAt(journalPath, "original.json")
			if err != nil {
				t.Fatal(err)
			}
			if err = bridge.Close(); err != nil {
				t.Fatal(err)
			}
			s, err := resumeAPKRemovalHostRestoration(t.Context(), f.host, digest, f.original.keys, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			review, err := s.Review(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			s.restorer.publish = func(a int, b string, c int, d string, flags uint) error {
				calls++
				if calls != 1 {
					return errors.New("publication continued after evidence loss")
				}
				if err := unix.Renameat2(a, b, c, d, flags); err != nil {
					return err
				}
				switch kind {
				case "role-receipt-replacement":
					path := filepath.Join(journalPath, apkRemovalReapedLeaf)
					raw, err := readSystemTestFileAt(journalPath, apkRemovalReapedLeaf)
					if err != nil {
						return err
					}
					if err = os.Remove(path); err != nil {
						return err
					}
					return writeSystemTestFileAt(journalPath, apkRemovalReapedLeaf, raw, 0400)
				case "unexpected-leaf":
					return os.WriteFile(filepath.Join(journalPath, "unaccounted.json"), []byte("{}\n"), 0400)
				default:
					path := filepath.Join(journalPath, apkRemovalHostLeaf)
					if kind == "retained-payload" {
						path = filepath.Join(journalPath, apkRemovalKeeperPayloadDirectory, "original-runtime", "bin", "syswarden-cli")
					}
					if err := os.Chmod(path, 0600); err != nil {
						return err
					}
					if err := os.WriteFile(path, []byte("changed retained evidence\n"), 0600); err != nil {
						return err
					}
					return os.Chmod(path, 0400)
				}
			}
			if err = s.Apply(t.Context(), apkTransitionDigest(review)); err == nil || calls != 1 || !s.closed || s.lease.lock != nil {
				t.Fatal("altered evidence did not revoke recovery", calls, err)
			}
			for i, name := range apkHostRestoreFixturePaths {
				raw, readErr := readSystemTestFileAt(f.host, name)
				if i == 0 {
					if readErr != nil || !bytes.Equal(raw, f.files[name]) {
						t.Fatal("first original publication was not preserved", readErr)
					}
				} else if !os.IsNotExist(readErr) {
					t.Fatal("later original was published after evidence loss", name, readErr)
				}
			}
			retained, err := readSystemTestFileAt(journalPath, "original.json")
			if err != nil || !bytes.Equal(original, retained) {
				t.Fatal("failure rewrote the authenticated original record", err)
			}
		})
	}
}
