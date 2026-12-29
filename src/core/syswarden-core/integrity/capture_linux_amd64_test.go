package integrity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func captureFixture(t *testing.T) (*os.Root, *os.File) {
	t.Helper()
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	fd, err := r.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fd.Close() })
	return r, fd
}

func captureWrite(t *testing.T, r *os.Root, name string, data []byte) {
	t.Helper()
	if err := r.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func captureFixtureIdentity(t *testing.T, dir *os.File) Root {
	t.Helper()
	root, err := InspectRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestCaptureRejectsSubstitutedRootBeforeLookup(t *testing.T) {
	_, approved := captureFixture(t)
	_, other := captureFixture(t)
	expected := captureFixtureIdentity(t, approved)
	for _, scope := range []Root{expected, {}} {
		root, files, err := capture(t.Context(), other, []string{"missing"}, scope)
		if err != ErrCaptureScope || root != (Root{}) || files != nil {
			t.Fatal("unapproved directory reached path lookup", err)
		}
	}
	if _, _, err := capture(t.Context(), approved, []string{"missing"}, expected); err != ErrCaptureUnavailable {
		t.Fatal("approved directory did not reach path lookup", err)
	}
}

func TestCapturePathSelection(t *testing.T) {
	valid := []string{".config/settings.toml", "a-1", "etc/app.conf", "z/sub_path"}
	if !validatePaths(valid) {
		t.Fatal("valid selection refused")
	}
	for _, paths := range [][]string{
		nil, {""}, {"."}, {".."}, {"../outside"}, {"a/../outside"}, {"a/./b"}, {"/root"}, {"a//b"}, {"dir/"}, {"a", "a/b"}, {"x", "x"}, {"z", "a"},
		{"a\x00b"}, {"a\nb"}, {"b c"}, {"a\\b"}, {"\xff"}, {"café"}, {"-flag"}, {"a/..data."}, {"a/-x"},
		{strings.Repeat("x", 256)}, {strings.Repeat("a/", 16) + "b"}, {strings.Repeat("a", 255) + "/" + strings.Repeat("b", 255) + "/c"},
	} {
		if validatePaths(paths) {
			t.Fatalf("invalid path accepted: %q", paths)
		}
	}
	paths := make([]string, MaxFiles+1)
	for i := range paths {
		paths[i] = fmt.Sprintf("file-%03d", i)
	}
	if !validatePaths(paths[:MaxFiles]) || validatePaths(paths) {
		t.Fatal("file count bound")
	}
}

func TestCaptureRootAndExactBytes(t *testing.T) {
	r, dir := captureFixture(t)
	if err := r.Mkdir("etc", 0700); err != nil {
		t.Fatal(err)
	}
	data := []byte{0, 'a', '\n', 255}
	captureWrite(t, r, "etc/a", data)
	captureWrite(t, r, "etc/b", nil)
	want, err := InspectRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, files, err := capture(t.Context(), dir, []string{"etc/a", "etc/b"}, want)
	if err != nil || len(files) != 2 || root != want {
		t.Fatal("capture", err)
	}
	var st unix.Stat_t
	if err = unix.Fstatat(int(dir.Fd()), "etc/a", &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatal(err)
	}
	got := files[0]
	if got.Device != root.Device || got.Inode != strconv.FormatUint(st.Ino, 10) ||
		got.UID != fmt.Sprint(st.Uid) || got.GID != fmt.Sprint(st.Gid) || got.Mode != "384" || got.Size != "4" || got.Path != "etc/a" ||
		got.SHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) || len(got.XAttrsSHA256) != 64 || files[1].SHA256 != fmt.Sprintf("%x", sha256.Sum256(nil)) {
		t.Fatal("metadata, order or raw byte mismatch")
	}
	if captureIdentity(unix.Stat_t{Mode: unix.S_IFREG | 07777}).Mode != "4095" {
		t.Fatal("special mode bits lost")
	}
	if err = r.Chmod("etc/a", 0400); err != nil {
		t.Fatal(err)
	}
	_, changed, err := capture(t.Context(), dir, []string{"etc/a"}, want)
	if err != nil || changed[0].Mode != "256" || changed[0].SHA256 != got.SHA256 {
		t.Fatal("mode drift", err)
	}
	for _, change := range []func(*unix.Stat_t){
		func(s *unix.Stat_t) { s.Uid++ }, func(s *unix.Stat_t) { s.Gid++ }, func(s *unix.Stat_t) { s.Nlink++ }, func(s *unix.Stat_t) { s.Ctim.Nsec++ },
	} {
		other := st
		change(&other)
		if sameCaptureMetadata(other, st) {
			t.Fatal("metadata change accepted")
		}
	}
	f, err := r.Open("etc/a")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err = InspectRoot(f); !errors.Is(err, ErrCaptureScope) {
		t.Fatal("regular root", err)
	}
	if err = dir.Close(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*os.File{nil, dir} {
		if got, err := InspectRoot(bad); !errors.Is(err, ErrCaptureScope) || got != (Root{}) {
			t.Fatal("unavailable root", err)
		}
	}
}

func TestCaptureUnsafeSelectionReturnsNothing(t *testing.T) {
	for _, kind := range []string{"missing", "symlink", "intermediate", "hardlink", "directory", "fifo", "traversal"} {
		t.Run(kind, func(t *testing.T) {
			r, dir := captureFixture(t)
			captureWrite(t, r, "a", []byte("synthetic-content"))
			name := "private-name"
			want := ErrCaptureUnavailable
			var err error
			switch kind {
			case "symlink":
				err = r.Symlink("a", name)
			case "intermediate":
				err = r.Symlink(".", name)
				name += "/a"
			case "hardlink":
				err = r.Link("a", name)
			case "directory":
				err = r.Mkdir(name, 0700)
			case "fifo":
				err = unix.Mkfifoat(int(dir.Fd()), name, 0600)
			case "traversal":
				name += "/../a"
				want = ErrCaptureScope
			}
			if err != nil {
				t.Fatal(err)
			}
			got, files, err := capture(t.Context(), dir, []string{"a", name}, captureFixtureIdentity(t, dir))
			if err != want || got != (Root{}) || files != nil {
				t.Fatal("unsafe or partial observation", err)
			}
		})
	}
}

func TestCaptureChangeInvalidatesWholeSelection(t *testing.T) {
	for _, kind := range []string{"replaced", "permission", "content", "second-read", "root", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			r, dir := captureFixture(t)
			captureWrite(t, r, "a", []byte("first"))
			captureWrite(t, r, "b", []byte("second"))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			want := ErrCaptureChanged
			read := func(ctx context.Context, proc int, p capturePin, budget *int) (File, error) {
				calls++
				if calls == 1 && kind == "replaced" {
					if err := r.Rename("a", "old"); err != nil {
						t.Fatal(err)
					}
					if err := unix.Mkfifoat(int(dir.Fd()), "a", 0600); err != nil {
						t.Fatal(err)
					}
				}
				file, err := readCapture(ctx, proc, p, budget)
				if err != nil {
					return File{}, err
				}
				if calls == 2 {
					switch kind {
					case "permission":
						err = r.Chmod("a", 0400)
					case "content":
						captureWrite(t, r, "a", []byte("alter"))
					case "cancelled":
						cancel()
						want = context.Canceled
					}
				}
				if calls == 4 {
					switch kind {
					case "second-read":
						file.SHA256 = strings.Repeat("0", 64)
					case "root":
						err = r.Chmod(".", 0500) // #nosec G302 -- [0500] This mode removes owner write while retaining traversal during the final read so a changed root invalidates the entire capture.
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				return file, nil
			}
			got, files, err := captureFiles(ctx, dir, []string{"a", "b"}, captureFixtureIdentity(t, dir), read)
			if kind == "root" {
				if e := r.Chmod(".", 0700); e != nil { // #nosec G302 -- [0700] This mode restores owner write and traversal after changing the capture root to 0500 so the temporary tree can be removed.
					t.Fatal(e)
				}
			}
			if got != (Root{}) || files != nil || err != want {
				t.Fatal("mixed observation", err)
			}
		})
	}
}

func TestCaptureChecksAncestorsBeforeEachRead(t *testing.T) {
	for _, changed := range []string{".", "profile", "profile/group"} {
		for _, after := range []int{1, 2, 3} {
			t.Run(fmt.Sprintf("%s/after-%d", changed, after), func(t *testing.T) {
				r, dir := captureFixture(t)
				if err := r.Chmod(".", 0700); err != nil { // #nosec G302 -- [0700] This mode sets a writable private root for creating descendants and establishes the baseline for the 0500 transition.
					t.Fatal(err)
				}
				for _, parent := range []string{"profile", "profile/group"} {
					if err := r.Mkdir(parent, 0700); err != nil {
						t.Fatal(err)
					}
				}
				paths := []string{"profile/group/a", "profile/group/b"}
				for _, path := range paths {
					captureWrite(t, r, path, []byte("unchanged"))
				}
				calls := 0
				read := func(ctx context.Context, proc int, pin capturePin, budget *int) (File, error) {
					file, err := readCapture(ctx, proc, pin, budget)
					calls++
					if calls == after {
						if err := r.Chmod(changed, 0500); err != nil { // #nosec G302 -- [0500] This mode changes an ancestor while leaving the selected file accessible so capture must stop before another read.
							t.Fatal(err)
						}
						if !pin.bound(int(dir.Fd())) {
							t.Fatal("fixture changed a selected file")
						}
					}
					return file, err
				}
				root := captureFixtureIdentity(t, dir)
				got, files, err := captureFiles(t.Context(), dir, paths, root, read)
				if calls != after || err != ErrCaptureChanged || got != (Root{}) || files != nil {
					t.Fatal("continued reading after a directory change or released partial rows", calls, err)
				}
				if err := r.Chmod(changed, 0700); err != nil { // #nosec G302 -- [0700] This mode restores the selected ancestor to its initial mode for a successful fresh capture.
					t.Fatal(err)
				}
				if got, files, err := capture(t.Context(), dir, paths, root); err != nil || got != root || len(files) != 2 {
					t.Fatal("fresh capture after restoring permissions failed", err)
				}
			})
		}
	}
}

func TestCapturePinsIntermediateDirectoriesAcrossReads(t *testing.T) {
	for _, change := range []string{"subtree", "mode", "appeared", "unchanged"} {
		t.Run(change, func(t *testing.T) {
			r, dir := captureFixture(t)
			for _, name := range []string{"config", "config/profile", "config/profile/group"} {
				if err := r.Mkdir(name, 0700); err != nil {
					t.Fatal(err)
				}
			}
			const path = "config/profile/group/entry"
			captureWrite(t, r, path, []byte("preserved"))
			paths := []string{path}
			if change == "appeared" {
				paths = append(paths, "config/profile/missing/entry")
			}
			root := captureFixtureIdentity(t, dir)
			calls := 0
			read := func(ctx context.Context, proc int, pin capturePin, budget *int) (File, error) {
				file, err := readCapture(ctx, proc, pin, budget)
				calls++
				if err == nil && calls == 2 {
					switch change {
					case "subtree":
						if err := r.Rename("config/profile", "config/retained"); err != nil {
							t.Fatal(err)
						}
						if err := r.Mkdir("config/profile", 0700); err != nil {
							t.Fatal(err)
						}
						err = r.Rename("config/retained/group", "config/profile/group")
					case "mode":
						err = r.Chmod("config/profile", 0710) // #nosec G302 -- [0710] Change only group traversal to test the second check of the intermediate directory.
					case "appeared":
						err = r.Mkdir("config/profile/missing", 0700)
					}
					if err != nil || !pin.bound(int(dir.Fd())) {
						t.Fatal("fixture changed the selected file", err)
					}
				}
				return file, err
			}
			got, files, err := captureSelection(t.Context(), dir, paths, root, read, change == "appeared")
			if calls != 2 {
				t.Fatal("missing second read")
			}
			if change == "unchanged" {
				if err != nil || got != root || len(files) != 1 || files[0].Path != path {
					t.Fatal("unchanged directory chain was refused", err)
				}
			} else if err != ErrCaptureChanged || got != (Root{}) || files != nil {
				t.Fatal("a changed intermediate directory released file rows", err)
			}
			if data, err := r.ReadFile(path); err != nil || string(data) != "preserved" {
				t.Fatal("capture altered file contents", err)
			}
		})
	}
}

func TestCaptureByteCeilings(t *testing.T) {
	r, dir := captureFixture(t)
	paths := []string{}
	block := make([]byte, MaxFileBytes)
	for i := 0; i < MaxTotalBytes/MaxFileBytes; i++ {
		name := fmt.Sprintf("file-%03d", i)
		paths = append(paths, name)
		captureWrite(t, r, name, block)
	}
	if _, _, err := capture(t.Context(), dir, paths, captureFixtureIdentity(t, dir)); err != nil {
		t.Fatal("exact capacity refused", err)
	}
	captureWrite(t, r, "z", []byte{1})
	for _, selection := range [][]string{append(slices.Clone(paths), "z"), {"z"}} {
		if len(selection) == 1 {
			captureWrite(t, r, "z", make([]byte, MaxFileBytes+1))
		}
		got, files, err := captureFiles(t.Context(), dir, selection, captureFixtureIdentity(t, dir), func(context.Context, int, capturePin, *int) (File, error) {
			t.Fatal("opened before full size preflight")
			return File{}, nil
		})
		if got != (Root{}) || files != nil || err != ErrCaptureLimit {
			t.Fatal("byte ceiling", err)
		}
	}
}

func TestCaptureAttributeVectorAndLimits(t *testing.T) {
	raw := []byte("user.test\x00system.posix_acl_access\x00security.capability\x00")
	values := map[string][]byte{"user.test": {}, "system.posix_acl_access": {2, 0}, "security.capability": {0, 1}}
	get := func(name string, buf []byte) (int, error) {
		copy(buf, values[name])
		return len(values[name]), nil
	}
	do := func(budget *int) (string, error) {
		return digestAttrs(t.Context(), budget, func(buf []byte) (int, error) {
			copy(buf, raw)
			return len(raw), nil
		}, get)
	}
	budget := len(raw) + 4
	digest, err := do(&budget)
	if err != nil || budget != 0 || digest != "941e2da0b3715ddc425f5ab6ed08c379a8608a475fb737c9985e839cef01f659" {
		t.Fatal("attribute vector", err)
	}
	for _, n := range []int{0, len(raw) - 1, len(raw) + 3} {
		if got, err := do(&n); got != "" || err != ErrCaptureLimit {
			t.Fatal("aggregate limit", err)
		}
	}
	for _, bad := range []string{"missing-nul", "a\x00a\x00", "\x00", strings.Repeat("x", 256) + "\x00", strings.Repeat("x\x00", maxAttrs+1)} {
		if names, err := attrNames([]byte(bad)); err == nil || names != nil {
			t.Fatal("unsafe attribute inventory accepted")
		}
	}
	for _, fail := range []error{unix.EACCES, unix.E2BIG, unix.ERANGE, unix.ENOTSUP} {
		budget = maxTotalAttrs
		if got, err := digestAttrs(t.Context(), &budget, func([]byte) (int, error) { return -1, fail }, get); got != "" || err == nil {
			t.Fatal("unavailable attributes reported as empty")
		}
	}
}

func TestCaptureVisibleAttributeChange(t *testing.T) {
	r, dir := captureFixture(t)
	captureWrite(t, r, "a", bytes.Repeat([]byte{1}, 32))
	file, err := r.Open("a")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	read := func() File {
		t.Helper()
		_, files, err := capture(t.Context(), dir, []string{"a"}, captureFixtureIdentity(t, dir))
		if err != nil {
			t.Fatal(err)
		}
		return files[0]
	}
	before := read()
	if err := unix.Fsetxattr(int(file.Fd()), "user.fixture", []byte{0, 1}, 0); err != nil {
		t.Fatal(err)
	}
	after := read()
	if before.SHA256 != after.SHA256 || before.XAttrsSHA256 == after.XAttrsSHA256 {
		t.Fatal("attribute change was lost")
	}
}
