//go:build linux

package system

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

func TestAPKHookDirectoryReleaseRequiresOriginalAndRecoversCuts(t *testing.T) {
	for _, cut := range []string{"complete", "intent", "renamed", "quarantined", "unlinked", "foreign", "substitution"} {
		t.Run(cut, func(t *testing.T) {
			base := t.TempDir()
			hooksPath := filepath.Join(base, "hooks")
			if err := os.Mkdir(hooksPath, 0755); err != nil {
				t.Fatal(err)
			} // #nosec G301 -- Model the real public APK hook directory inside the private test root.
			if err := os.Chmod(hooksPath, 0755); err != nil {
				t.Fatal(err)
			} // #nosec G302 -- Set the modeled public directory mode independent of the test umask.
			dir, err := openExistingPinnedServiceDirectory(hooksPath)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.close()
			origin, err := observeAPKSharedHookDirectory(dir)
			if errors.Is(err, unix.EOPNOTSUPP) {
				t.Skipf("test filesystem has no file handles: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			private, err := openExistingPinnedServiceDirectory(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer private.close()
			execution := strings.Repeat("a", 64)
			binding := &config.APKHookMarkerBinding{Record: config.APKHookDirectoryMarker{ExecutionSHA256: execution}, Parent: *origin}
			file, err := dir.root.OpenFile(binding.Name(), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			before, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			id, err := apkLauncherIdentity(before)
			if err != nil {
				t.Fatal(err)
			}
			binding.OriginalDevice, binding.OriginalInode, binding.UID, binding.GID = id.Device, id.Inode, id.UID, id.GID
			binding.Record.Generation, err = config.ObserveAPKHookFileGeneration(file)
			if err != nil {
				t.Fatal(err)
			}
			hash := strings.Repeat("c", 64)
			plan := config.APKHookMarkerReleasePlan{Schema: config.APKHookMarkerReleaseSchema, ExecutionSHA256: execution, ClosureSHA256: hash, MarkerSHA256: hash, ArchivedPayloadSHA256: hash, WorldSHA256: hash, DatabaseSHA256: hash}
			do := func(approval string, after func(string) error) (APKHookDirectoryRelease, error) {
				return finishErasedAPKHookDirectory(t.Context(), dir, private, binding, plan, approval, func() error { return verifyAPKSharedHookDirectoryOrigin(dir, origin) }, after)
			}
			review, err := do("", nil)
			if err != nil || review.Disposition != "original-marker-present" {
				t.Fatal(review, err)
			}
			if _, err := do(hash, nil); err == nil {
				t.Fatal("incorrect approval accepted")
			}
			if names, err := fs.ReadDir(private.root.FS(), "."); err != nil || len(names) != 0 {
				t.Fatal("review changed private state", names, err)
			}
			switch cut {
			case "foreign":
				if err := dir.root.WriteFile("administrator", []byte("independent"), 0600); err != nil {
					t.Fatal(err)
				}
			case "substitution":
				if err := dir.root.Remove(binding.Name()); err != nil {
					t.Fatal(err)
				}
				if err := dir.root.WriteFile(binding.Name(), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if cut == "foreign" || cut == "substitution" {
				if _, err := do(review.ApprovalSHA256, nil); err == nil {
					t.Fatal("ambiguous inventory accepted")
				}
				if _, err := dir.root.Lstat(binding.Name()); err != nil {
					t.Fatal("a name was removed on refusal", err)
				}
				if names, err := fs.ReadDir(private.root.FS(), "."); err != nil || len(names) != 0 {
					t.Fatal("unexpected release evidence", names, err)
				}
				return
			}
			stop := errors.New("stop after durable original phase")
			_, err = do(review.ApprovalSHA256, func(phase string) error {
				if phase == cut {
					return stop
				}
				return nil
			})
			if cut != "complete" && !errors.Is(err, stop) || cut == "complete" && err != nil {
				t.Fatal(cut, err)
			}
			for range 2 {
				out, err := do(review.ApprovalSHA256, nil)
				if err != nil || out.Disposition != "original-directory-preserved-marker-names-absent" {
					t.Fatal(out, err)
				}
			}
			info, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			removed, err := apkLauncherIdentity(info)
			if err != nil || removed.Links != 0 || removed.Inode != id.Inode {
				t.Fatal("wrong marker removed", removed, err)
			}
			if names, err := fs.ReadDir(dir.root.FS(), "."); err != nil || len(names) != 0 {
				t.Fatal("directory not empty", names, err)
			}
			if err := verifyAPKSharedHookDirectoryOrigin(dir, origin); err != nil {
				t.Fatal(err)
			}
		})
	}
}
