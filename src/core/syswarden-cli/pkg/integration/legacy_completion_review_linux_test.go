//go:build linux

package integration

import (
	"errors"
	"os"
	"testing"
)

func TestReviewedLegacyCompletionRetiresOnlyAnnouncedGeneration(t *testing.T) {
	for _, state := range []string{"original", "replaced", "replaced-directory", "appeared", "missing", "modified", "symlink", "occupied-quarantine", "quarantine-only", "quarantine-symlink", "symlink-parent"} {
		t.Run(state, func(t *testing.T) {
			parent, _, uid, gid := newOwnedArtifactRemovalFixture(t)
			root, err := os.OpenRoot(parent)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			})
			const dir = legacyCompletionDirectoryName
			const name = dir + "/" + legacyCompletionName
			quarantine := dir + "/" + exactArtifactQuarantineName(legacyCompletionName)
			exact := []byte("synthetic historical completion\n")
			expected := exactContentExpectation("test legacy Bash completion", legacyCompletionName, exact, 0600)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			if state == "symlink-parent" {
				must(root.Symlink("managed.d", dir))
			} else {
				must(root.Mkdir(dir, 0700))
			}
			switch state {
			case "appeared", "missing", "quarantine-only", "quarantine-symlink":
			case "modified":
				must(root.WriteFile(name, []byte("administrator"), 0600))
			case "symlink":
				must(root.WriteFile("outside", []byte("owner"), 0600))
				must(root.Symlink("../outside", name))
			default:
				must(root.WriteFile(name, exact, 0600))
			}
			var privateBefore os.FileInfo
			switch state {
			case "occupied-quarantine":
				must(root.WriteFile(quarantine, []byte("preserve"), 0600))
			case "quarantine-only":
				// Even identical administrator bytes in a private name are outside this approval.
				must(root.WriteFile(quarantine, exact, 0600))
			case "quarantine-symlink":
				must(root.WriteFile("outside", []byte("owner"), 0600))
				must(root.Symlink("../outside", quarantine))
			}
			if state == "occupied-quarantine" || state == "quarantine-only" || state == "quarantine-symlink" {
				privateBefore, err = root.Lstat(quarantine)
				must(err)
			}
			review, err := legacyBashCompletionAt(completionPaths{parent, parent + "/managed.d"}, uid, gid, expected)
			must(err)
			switch state {
			case "appeared", "missing":
				if review.Disposition != "absent" {
					t.Fatal(review)
				}
			case "modified", "symlink", "occupied-quarantine", "quarantine-only", "quarantine-symlink", "symlink-parent":
				if review.Disposition != "preserve" {
					t.Fatal(review)
				}
			default:
				if review.Disposition != "remove" || len(review.GenerationSHA256) != 64 {
					t.Fatal(review)
				}
			}
			switch state {
			case "replaced":
				must(root.Rename(name, name+".saved"))
				must(root.WriteFile(name, exact, 0600))
			case "replaced-directory":
				must(root.Rename(dir, dir+".saved"))
				must(root.Mkdir(dir, 0700))
				must(root.Rename(dir+".saved/"+legacyCompletionName, name))
			case "appeared":
				must(root.WriteFile(name, exact, 0600))
			}
			now, err := legacyBashCompletionAt(completionPaths{parent, parent + "/managed.d"}, uid, gid, expected)
			if err == nil && now != review {
				err = errors.New("review changed")
			}
			if err == nil && review.Disposition == "remove" {
				raw, digest := testCompletionApprovedPlan(t, review)
				err = runLegacyCompletionTransaction(completionPaths{parent, parent + "/managed.d"}, uid, gid, expected, review, raw, digest, false, func() error { return nil }, defaultExactOwnedArtifactRemovalOptions())
			}
			stale := state == "replaced" || state == "replaced-directory" || state == "appeared"
			if stale != (err != nil) {
				t.Fatalf("generation check: %v", err)
			}
			_, err = root.Lstat(name)
			if state == "original" || state == "missing" || state == "quarantine-only" || state == "quarantine-symlink" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unexpected public name", err)
				}
			} else {
				must(err)
			}
			if privateBefore != nil {
				after, err := root.Lstat(quarantine)
				must(err)
				want := map[string]string{"occupied-quarantine": "preserve", "quarantine-only": string(exact), "quarantine-symlink": "owner"}
				data, err := root.ReadFile(quarantine)
				if !os.SameFile(privateBefore, after) || after.Mode() != privateBefore.Mode() || err != nil || string(data) != want[state] {
					t.Fatal("unrelated private name or its target changed", err)
				}
			}
		})
	}
}

func TestReviewedLegacyCompletionAbsentInstallCreatesNothing(t *testing.T) {
	parent, _, uid, gid := newOwnedArtifactRemovalFixture(t)
	root, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	expected := exactContentExpectation("test completion", legacyCompletionName, []byte("historical\n"), 0600)
	if err := root.Mkdir(legacyCompletionDirectoryName, 0700); err != nil {
		t.Fatal(err)
	}
	before, err := root.Stat(legacyCompletionDirectoryName)
	if err != nil {
		t.Fatal(err)
	}
	review, err := legacyBashCompletionAt(completionPaths{parent, parent + "/managed.d"}, uid, gid, expected)
	if err != nil || review.Disposition != "absent" {
		t.Fatal(review, err)
	}
	if err := applyPreservedLegacyCompletionAt(completionPaths{parent, parent + "/managed.d"}, uid, gid, expected, review); err != nil {
		t.Fatal(err)
	}
	after, err := root.Stat(legacyCompletionDirectoryName)
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("absent completion mutated its parent", err)
	}
	d, err := root.Open(legacyCompletionDirectoryName)
	if err != nil {
		t.Fatal(err)
	}
	names, err := d.Readdirnames(-1)
	if closeErr := d.Close(); err != nil || closeErr != nil || len(names) != 0 {
		t.Fatal(names, err, closeErr)
	}
}
