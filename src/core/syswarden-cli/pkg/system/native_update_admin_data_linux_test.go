//go:build linux

package system

import (
	"bytes"
	"context"
	"encoding/json"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeUpdateCronDataWitnessPreservesActualMetadataWithoutFollowingLinks(t *testing.T) {
	for _, change := range []string{"untouched", "edited-crontab", "same-byte-replacement", "mode", "membership", "external-link-target", "link-replacement", "special-node", "cancelled"} {
		t.Run(change, func(t *testing.T) {
			parent := t.TempDir()
			spool := filepath.Join(parent, "cron")
			if err := os.Mkdir(spool, 0750); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(spool, "administrator")
			original := []byte("17 * * * * /usr/local/bin/admin-job\n")
			if err := os.WriteFile(file, original, 0640); err != nil { // #nosec G306 -- Private synthetic crontab must retain its original group-readable mode.
				t.Fatal(err)
			}
			external := filepath.Join(parent, "external")
			if err := os.WriteFile(external, []byte("outside"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(external, filepath.Join(spool, "link")); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(parent)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			}()
			before, err := captureNativeUpdateDataDirectory(t.Context(), root, "cron")
			if err != nil {
				t.Fatal(err)
			}
			var records []nativeUpdateDataEntry
			if err := json.Unmarshal(before, &records); err != nil {
				t.Fatal(err)
			}
			if len(records) != 3 {
				t.Fatal("spool inventory lost original entries")
			}
			ctx := t.Context()
			switch change {
			case "edited-crontab":
				err = os.WriteFile(file, []byte("19 * * * * /usr/local/bin/admin-job\n"), 0600)
			case "same-byte-replacement":
				next := filepath.Join(spool, "next")
				if err = os.WriteFile(next, original, 0640); err == nil { // #nosec G306 -- Same-byte replacement fixture preserves original mode to isolate inode changes.
					err = os.Rename(next, file)
				}
			case "mode":
				err = os.Chmod(file, 0600)
			case "membership":
				err = os.WriteFile(filepath.Join(spool, "another-user"), original, 0600)
			case "external-link-target":
				err = os.WriteFile(external, []byte("outside changed"), 0600)
			case "link-replacement":
				if err = os.Remove(filepath.Join(spool, "link")); err == nil {
					err = os.Symlink("other-target", filepath.Join(spool, "link"))
				}
			case "special-node":
				err = unix.Mkfifo(filepath.Join(spool, "fifo"), 0600)
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			after, err := captureNativeUpdateDataDirectory(ctx, root, "cron")
			same := change == "untouched" || change == "external-link-target"
			if change == "special-node" || change == "cancelled" {
				if err == nil {
					t.Fatal("unsupported or cancelled read accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(before, after) != same {
				t.Fatal("wrong preserved original data decision")
			}
		})
	}
}
