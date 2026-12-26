package journal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

const reviewedDirectory = "reviewed-publications"

func reviewedPublications(t *testing.T, work string) adjacentFixture {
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
	return f
}

// Exercise the existing mandatory writer probes during the final custody
// lookup. Require both locks, the full original inventory and a successful
// authenticated read of both windows after the child exits.
func (f adjacentFixture) duringReadback(t *testing.T, probe func()) {
	t.Helper()
	dirs := []string{f.anchorPath, f.path}
	before := adversarialSnapshot(t, dirs)
	if len(before) != 7 {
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
	f.verify(t)
	if calls != 1 {
		t.Fatal("missing or repeated retained publication probe")
	}
	requireAdversarialSnapshot(t, before, dirs)
}

// Both operations first run on a disposable file under the same parent.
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
	for _, target := range []string{name, checkpoint} {
		checkRetainedControl(t, work, canary, attack, target)
		err := attemptRetainedChange(t, work, attack, filepath.Join(reviewedDirectory, target))
		if !errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EPERM) {
			t.Fatal("retained change was not denied by access control", err)
		}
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
	want := ""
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
	work := t.TempDir()
	root, err := os.OpenRoot(work)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.Mkdir("attacker", 0700); err != nil {
		t.Fatal(err)
	}
	canary, err := root.OpenRoot("attacker")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = canary.Close() }()
	f := reviewedPublications(t, work)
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
