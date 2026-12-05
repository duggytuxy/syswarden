//go:build linux

package system

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNativeDEBFinishSelection(t *testing.T) {
	apt := []string{"/usr/bin/dpkg", "--status-fd", "16", "--no-triggers", "--force-depends", "--abort-after=1", "--remove", "syswarden-base:amd64"}
	for _, argv := range [][]string{apt, {"dpkg", "-r", "syswarden"}, {"dpkg", "--purge", "syswarden:amd64"}} {
		if _, _, err := nativeDEBFinishSelection(argv); err != nil {
			t.Fatal(err)
		}
	}
	for _, argv := range [][]string{nil, {"dpkg"}, {"dpkg", "--remove", "foreign"}, {"dpkg", "-P", "syswarden:all"},
		{"dpkg", "-r", "syswarden", "foreign"}, {"dpkg", "--purge", "--pending"}, {"other", "-r", "syswarden"}} {
		if _, _, err := nativeDEBFinishSelection(argv); err == nil {
			t.Fatalf("accepted %q", argv)
		}
	}
	for index, value := range map[int]string{1: "--log", 2: "02", 3: "--force-all", 4: "--force-all", 5: "--abort-after=2", 6: "--unpack", 7: "foreign:amd64"} {
		argv := append([]string(nil), apt...)
		argv[index] = value
		if _, _, err := nativeDEBFinishSelection(argv); err == nil {
			t.Fatalf("accepted %q", argv)
		}
	}
}

func TestNativeDEBFinishAPTOuterRequest(t *testing.T) {
	for _, frontend := range []string{"apt", "apt-get"} {
		for _, action := range []string{"remove", "purge"} {
			if err := nativeDEBFinishAPTRemoval([]string{frontend, "-y", "--no-download", action, "syswarden-base"}, "/usr/bin/"+frontend, "syswarden-base", "remove"); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, argv := range [][]string{{"apt", "-o", "dpkg::post-invoke", "remove", "syswarden"}, {"apt", "purge", "foreign"},
		{"apt", "remove", "foreign", "syswarden"}, {"apt-get", "remove", "syswarden"}, {"apt", "install", "syswarden"}} {
		if err := nativeDEBFinishAPTRemoval(argv, "/usr/bin/apt", "syswarden", "remove"); err == nil {
			t.Fatalf("accepted %q", argv)
		}
	}
}

func TestNativeDEBFinishStatusPipe(t *testing.T) {
	for _, test := range []struct {
		name, read, write, target string
		valid                     bool
	}{
		{"original", "00", "02000001", "pipe:[407]", true},
		{"another-pipe", "00", "02000001", "pipe:[408]", false},
		{"wrong-frontend-mode", "01", "02000001", "pipe:[407]", false},
		{"wrong-backend-mode", "00", "02000000", "pipe:[407]", false},
		{"opath", "010000000", "01", "pipe:[407]", false},
		{"non-octal", "08", "01", "pipe:[407]", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := func(fd, target, flags string) *os.Root {
				t.Helper()
				dir := t.TempDir()
				for _, part := range []string{"fd", "fdinfo"} {
					if err := os.Mkdir(filepath.Join(dir, part), 0700); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(target, filepath.Join(dir, "fd", fd)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "fdinfo", fd), []byte("flags:\t"+flags+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
				r, err := os.OpenRoot(dir)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := r.Close(); err != nil {
						t.Error(err)
					}
				})
				return r
			}
			err := attestNativeDEBStatusPipe(root("8", test.target, test.read), root("16", "pipe:[407]", test.write), "16")
			if (err == nil) != test.valid {
				t.Fatal(err)
			}
		})
	}
}
