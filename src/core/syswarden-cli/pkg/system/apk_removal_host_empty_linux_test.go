//go:build linux

package system

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestAPKHostRestorationPreservesEmptyOriginalFiles(t *testing.T) {
	for _, removed := range []bool{false, true} {
		name := "preserved"
		if removed {
			name = "restored"
		}
		t.Run(name, func(t *testing.T) {
			const target = "etc/syswarden/empty.conf"
			f := apkHostRestoreTestFixture(t, func(host string) {
				if err := writeSystemTestFileAt(host, target, nil, 0640); err != nil {
					t.Fatal(err)
				}
			})
			original, err := f.journal.readHostEvidence()
			if err != nil {
				t.Fatal(err)
			}
			originalBytes, err := apkExecutionJSON(original)
			if err != nil {
				t.Fatal(err)
			}
			if removed {
				if err = os.Remove(filepath.Join(f.host, target)); err != nil {
					t.Fatal(err)
				}
			}
			r := f.open(t, func(context.Context) error { return nil })
			review, err := r.reviewCurrent(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err = r.Apply(t.Context(), apkTransitionDigest(review)); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(f.host, target))
			if err != nil || len(data) != 0 {
				t.Fatal("original empty file was not preserved", err)
			}
			info, err := os.Lstat(filepath.Join(f.host, target))
			if err != nil {
				t.Fatal(err)
			}
			actual := apkRemovalHostIdentity(info)
			for _, entry := range original.Entries {
				if entry.Path == target {
					wanted := entry.Identity
					if actual.Mode != wanted.Mode || actual.UID != wanted.UID || actual.GID != wanted.GID || actual.Size != 0 || actual.Links != 1 || actual.ModifiedSec != wanted.ModifiedSec || actual.ModifiedNS != wanted.ModifiedNS {
						t.Fatal("empty-file metadata changed")
					}
					if !removed && actual != wanted {
						t.Fatal("unchanged empty file was replaced")
					}
				}
			}
			f.assertOriginalFiles(t)
			after, err := f.journal.readHostEvidence()
			if err != nil {
				t.Fatal(err)
			}
			afterBytes, err := apkExecutionJSON(after)
			if err != nil || !bytes.Equal(originalBytes, afterBytes) {
				t.Fatal("original evidence was rewritten", err)
			}
			if err = writeSystemTestFileAt(f.host, target, []byte("# changed administrator configuration\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = r.reviewCurrent(t.Context()); err == nil {
				t.Fatal("nonempty administrator change was accepted")
			}
		})
	}
}
