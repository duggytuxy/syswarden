package journal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	contracts "syswarden-core/contracts/v5"
)

const activeWriterDirectory = "active-writer"

// Use the same exclusive create or symbolic link operation on a private
// canary first. The protected directory itself must be visible to this UID.
func probeWriterPlacement(t *testing.T, canary *os.Root, attack, entry string) error {
	t.Helper()
	pending, final := checkpointNames(testName)
	if (entry != pending && entry != final) || filepath.Base(canary.Name()) != "attacker" {
		t.Fatal("invalid active writer probe")
	}
	parent := filepath.Dir(canary.Name())
	requireNoInheritedStorage(t, []string{filepath.Join(parent, activeWriterDirectory)})
	work, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = work.Close() }()
	if info, err := work.Lstat(activeWriterDirectory); err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("active writer directory missing or unreachable", err)
	}
	place := func(name string) error {
		if attack == "writer-symlink" {
			return work.Symlink("../attacker/probe", name)
		}
		f, err := work.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			t.Fatal("cannot close created entry", err)
		}
		return nil
	}
	if err := place(filepath.Join("attacker", entry)); err != nil {
		t.Fatal("attacker could not place the same entry in its own directory", err)
	}
	if err := canary.Remove(entry); err != nil {
		t.Fatal("positive control missing", err)
	}
	return place(filepath.Join(activeWriterDirectory, entry))
}

func testActiveWriterBoundary(t *testing.T, work, canary string) {
	t.Helper()
	review := reviewedPublications(t, work)
	path := filepath.Join(work, activeWriterDirectory)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := openFixtureDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	writer := create(t, dir, testLimits())
	appendEvent(t, writer)
	before := snapshot(t, writer)
	dirs := []string{path}
	original := adversarialSnapshot(t, dirs)
	if len(original) != 2 || original[filepath.Join(path, testName)].Data != string(before.Data) {
		t.Fatal("incomplete active writer fixture")
	}
	pending, final := checkpointNames(testName)
	for _, op := range []string{"create", "symlink"} {
		for _, target := range []struct{ label, name string }{{"pending", pending}, {"final", final}} {
			t.Run(op+"-"+target.label, func(t *testing.T) {
				review.duringReadback(t, func() {
					runAdversary(t, canary, "writer-"+op, target.name, nil)
				})
				requireAdversarialSnapshot(t, original, dirs)
				if err := writer.VerifyWriter(before.End); err != nil {
					t.Fatal("writer custody lost after a denied placement", err)
				}
			})
		}
	}
	t.Run("verified-reopen", func(t *testing.T) {
		frame, end, err := contracts.EncodeEventJournalFrame(event(t), before.End)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := writer.Append(before.End, event(t)); err != nil || got.End != end || got.Frames != 2 {
			t.Fatal("authorized post-attack append failed", err)
		}
		cp, sig, trust := signed(t, freeze(t, writer))
		if _, err := writer.PublishCheckpoint(cp, sig, trust); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		checkPublishedWriter(t, dir, trust, append(before.Data, frame...))
	})
}

func checkPublishedWriter(t *testing.T, dir *os.File, trust contracts.JournalCheckpointContext, expected []byte) {
	t.Helper()
	reader, err := OpenPublishedSegment(dir, testName, trust, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.Snapshot()
	if err = errors.Join(err, reader.Close()); err != nil || !bytes.Equal(got.Data, expected) {
		t.Fatal("authenticated reopen lost acknowledged history", err)
	}
}

// Exercise the exact probe under the fixture owner. If placement succeeds,
// writer creation must still preserve the occupied name and its target.
func TestWriterRejectsCheckpointPlacement(t *testing.T) {
	pending, final := checkpointNames(testName)
	for _, op := range []string{"writer-create", "writer-symlink"} {
		for _, name := range []string{pending, final} {
			t.Run(op+"/"+name, func(t *testing.T) {
				work := t.TempDir()
				path, control := filepath.Join(work, activeWriterDirectory), filepath.Join(work, "attacker")
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(control, 0700); err != nil {
					t.Fatal(err)
				}
				canary, err := os.OpenRoot(control)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = canary.Close() }()
				if err := canary.WriteFile("probe", []byte("unrelated"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := probeWriterPlacement(t, canary, op, name); err != nil {
					t.Fatal("owner failed to exercise the exact placement probe", err)
				}
				dir, err := openFixtureDirectory(path)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = dir.Close() }()
				if writer, err := CreateSegment(dir, testName, startCursor(), testLimits()); writer != nil || !errors.Is(err, ErrCheckpointCollision) {
					t.Fatal("occupied checkpoint name accepted", err)
				}
				entries, err := dir.ReadDir(-1)
				if err != nil || len(entries) != 1 || entries[0].Name() != name || (entries[0].Type()&os.ModeSymlink != 0) != (op == "writer-symlink") {
					t.Fatal("placement changed or segment created", err)
				}
				if data, err := canary.ReadFile("probe"); err != nil || string(data) != "unrelated" {
					t.Fatal("unrelated control changed", err)
				}
			})
		}
	}
}

// With owner access, a genuine checkpoint can outlive a displaced segment.
// Creating an empty writer must never complete that pair, even for an
// authenticated empty history. Restore only the original fixture inode.
func TestWriterRejectsOrphanedCheckpoint(t *testing.T) {
	for _, kind := range []string{"pending", "final"} {
		t.Run(kind, func(t *testing.T) {
			dir, path := testDirectory(t)
			s := create(t, dir, testLimits())
			cp, sig, trust := signed(t, freeze(t, s))
			if _, err := s.PublishCheckpoint(cp, sig, trust); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			pending, final := checkpointNames(testName)
			if kind == "pending" {
				if err := root.Rename(final, pending); err != nil {
					t.Fatal(err)
				}
			}
			if err := root.Rename(testName, "retained"); err != nil {
				t.Fatal(err)
			}
			dirs := []string{path}
			before := adversarialSnapshot(t, dirs)
			if writer, err := CreateSegment(dir, testName, startCursor(), testLimits()); writer != nil || !errors.Is(err, ErrCheckpointCollision) {
				t.Fatal("retained checkpoint gained a replacement segment", err)
			}
			requireAdversarialSnapshot(t, before, dirs)
			if err := root.Rename("retained", testName); err != nil {
				t.Fatal(err)
			}
			if kind == "pending" {
				if err := root.Rename(pending, final); err != nil {
					t.Fatal(err)
				}
			}
			checkPublishedWriter(t, dir, trust, nil)
		})
	}
}
