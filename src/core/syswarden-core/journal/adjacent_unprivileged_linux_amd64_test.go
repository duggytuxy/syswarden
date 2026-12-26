package journal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

const reviewedDirectory = "reviewed-publications"

type reviewedHistory struct {
	adjacentFixture
	history []RetainedSegment
}

func reviewedPublications(t *testing.T, work string) reviewedHistory {
	t.Helper()
	path := filepath.Join(work, reviewedDirectory)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := openFixtureDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	f := adjacentPublicationsIn(t, dir, path)
	f.commit(t)
	history := []RetainedSegment{f.first, f.last}
	s, err := f.source.CreateNextSegment(t.Context(), dir, thirdSegment, history, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	appendEvent(t, s)
	entry := sealForRotation(t, s, f.last.Trust.ExpectedNext)
	head, err := CommitCustodiedPublication(f.backend, f.source.AnchorDirectory, dir, entry.Name, testLimits())
	if err != nil || head != entry.Trust.ExpectedNext {
		t.Fatal("successor commitment failed", err)
	}
	return reviewedHistory{f, append(history, entry)}
}

// Exercise the existing mandatory writer probes during the final custody
// lookup. Require both locks, the full original inventory and a successful
// authenticated read of all three windows after the child exits.
func (f reviewedHistory) duringReadback(t *testing.T, probe func()) {
	t.Helper()
	dirs := []string{f.anchorPath, f.path}
	before := adversarialSnapshot(t, dirs)
	if len(before) != 9 {
		t.Fatal("incomplete retained inventory")
	}
	calls, lookup := 0, f.backend.loads+2
	f.backend.hook = func(stage string) {
		if stage != "state" || f.backend.loads != lookup {
			return
		}
		for _, directory := range []*os.File{f.source.AnchorDirectory, f.dir} {
			if other, err := openDirectory(directory); other != nil || !errors.Is(err, ErrLocked) {
				t.Fatal("review released a local lock before the probe", err)
			}
		}
		probe()
		calls++
	}
	defer func() { f.backend.hook = nil }()
	verifyRetainedWindows(t, f.source, f.dir, f.history)
	if calls != 1 {
		t.Fatal("missing or repeated retained publication probe")
	}
	requireAdversarialSnapshot(t, before, dirs)
}

// All operations first run on a disposable file under the same parent.
// The caller attests the child's identity and compares the protected files.
func probeRetainedPublications(t *testing.T, canary *os.Root, attack, entry string) {
	t.Helper()
	parent := filepath.Dir(canary.Name())
	requireNoInheritedStorage(t, []string{filepath.Join(parent, reviewedDirectory)})
	work, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = work.Close() }()
	if info, err := work.Lstat(reviewedDirectory); err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("retained directory is not visible", err)
	}
	pending, final := checkpointNames(testName)
	if entry != pending && entry != final || filepath.Base(canary.Name()) != "attacker" {
		t.Fatal("wrong publication probe")
	}
	name := testName
	if entry == final {
		name = otherName
	}
	_, checkpoint := checkpointNames(name)
	check := func(action, target string) {
		t.Helper()
		checkRetainedControl(t, work, canary, action, target)
		err := attemptRetainedChange(t, work, action, filepath.Join(reviewedDirectory, target))
		if !errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EPERM) {
			t.Fatal("retained operation was not denied by access control", err)
		}
	}
	check(attack, name)
	check(attack, checkpoint)
	if attack == "writer-create" {
		check("link", name)
		check("link", checkpoint)
	}
	_, latest := checkpointNames(thirdSegment)
	if entry == pending {
		check(attack, thirdSegment)
		check(attack, latest)
		if attack == "writer-create" {
			check("link", thirdSegment)
			check("link", latest)
		}
	} else {
		action := "read"
		if attack == "writer-symlink" {
			action = "unlink"
		}
		check(action, thirdSegment)
		check(action, latest)
	}
}

func checkRetainedControl(t *testing.T, work, canary *os.Root, attack, target string) {
	t.Helper()
	if err := canary.WriteFile(target, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := attemptRetainedChange(t, work, attack, filepath.Join("attacker", target)); err != nil {
		t.Fatal("positive control failed", err)
	}
	if attack == "unlink" {
		if _, err := canary.Lstat(target); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("positive control still exists", err)
		}
		return
	}
	want := ""
	if attack == "read" || attack == "link" {
		want = "original"
	}
	if attack == "link" {
		first, err := canary.Lstat(target)
		if err != nil {
			t.Fatal(err)
		}
		second, err := canary.Lstat("linked")
		if err != nil || !os.SameFile(first, second) {
			t.Fatal("positive control created no second name", err)
		}
		if err := canary.Remove("linked"); err != nil {
			t.Fatal(err)
		}
	}
	if attack == "writer-symlink" {
		want = "replacement"
	}
	if got, err := canary.ReadFile(target); err != nil || string(got) != want {
		t.Fatal("positive control had no effect", err)
	}
	if err := canary.Remove(target); err != nil {
		t.Fatal(err)
	}
}

func attemptRetainedChange(t *testing.T, work *os.Root, attack, target string) error {
	t.Helper()
	switch attack {
	case "link":
		return work.Link(target, "attacker/linked")
	case "read":
		_, err := work.ReadFile(target)
		return err
	case "unlink":
		return work.Remove(target)
	case "writer-create":
		f, err := work.OpenFile(target, os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			t.Fatal("cannot close truncated file", err)
		}
		return nil
	case "writer-symlink":
		if err := work.WriteFile("attacker/source", []byte("replacement"), 0600); err != nil {
			t.Fatal("cannot prepare the rename source", err)
		}
		return work.Rename("attacker/source", target)
	default:
		return errors.New("unknown retained operation")
	}
}

func TestRetainedProbeChecksLockedPairAndPositiveControls(t *testing.T) {
	f, root, canary := probeHistoryFixture(t)
	for _, name := range []string{testName, otherName} {
		_, checkpoint := checkpointNames(name)
		for _, entry := range []string{name, checkpoint} {
			for _, attack := range []string{"writer-create", "writer-symlink"} {
				f.duringReadback(t, func() {
					checkRetainedControl(t, root, canary, attack, entry)
				})
			}
		}
	}
}

func probeHistoryFixture(t *testing.T) (reviewedHistory, *os.Root, *os.Root) {
	t.Helper()
	work := t.TempDir()
	root, err := os.OpenRoot(work)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := root.Mkdir("attacker", 0700); err != nil {
		t.Fatal(err)
	}
	canary, err := root.OpenRoot("attacker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = canary.Close() })
	return reviewedPublications(t, work), root, canary
}

func TestRetainedSuccessorControlsDuringReadback(t *testing.T) {
	f, root, canary := probeHistoryFixture(t)
	_, checkpoint := checkpointNames(thirdSegment)
	for _, entry := range []string{thirdSegment, checkpoint} {
		for _, action := range []string{"writer-create", "writer-symlink", "read", "unlink"} {
			f.duringReadback(t, func() {
				checkRetainedControl(t, root, canary, action, entry)
			})
		}
	}
}

func TestRetainedLinksBlockReadbackAtCustodyClose(t *testing.T) {
	f, root, canary := probeHistoryFixture(t)
	for _, entry := range f.history {
		_, checkpoint := checkpointNames(entry.Name)
		for _, target := range []string{entry.Name, checkpoint} {
			f.duringReadback(t, func() {
				checkRetainedControl(t, root, canary, "link", target)
			})
			name := filepath.Join(reviewedDirectory, target)
			before, err := root.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			// The owner can create a second name after the last protected
			// lookup. Leave it in place until the failed read has returned.
			f.backend.hook = func(at string) {
				if at == "close" {
					if err := attemptRetainedChange(t, root, "link", name); err != nil {
						t.Fatal(err)
					}
				}
			}
			out, err := f.source.ReadRetainedWindows(f.dir, f.history)
			f.backend.hook = nil
			if !errors.Is(err, ErrUnsafeStorage) || out != nil {
				t.Fatal("shared publication released private history", err)
			}
			if got, err := canary.ReadFile("linked"); err != nil || string(got) != string(before) {
				t.Fatal("disputed input was changed or removed", err)
			}
			if err := canary.Remove("linked"); err != nil {
				t.Fatal(err)
			}
			verifyRetainedWindows(t, f.source, f.dir, f.history)
		}
	}
}
