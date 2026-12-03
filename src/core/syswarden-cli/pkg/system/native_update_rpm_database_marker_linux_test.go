//go:build linux

package system

import (
	"os"
	"path/filepath"
	"testing"
)

const rpmMarkerFixturePath = "/usr/lib/sysimage/rpm/.rpmdbdirsymlink_created"

func rpmDatabaseMarkerFixture(t *testing.T, root string, data []byte) string {
	t.Helper()
	path := nativeRPMQueryLogical(root, rpmMarkerFixturePath)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil { // #nosec G302 -- Exact protected native marker mode inside the private test fixture.
		t.Fatal(err)
	}
	return path
}

func TestNativeRPMDatabaseMarkerRetainsExactPresenceAndAbsence(t *testing.T) {
	for _, present := range []bool{false, true} {
		t.Run(map[bool]string{false: "absent", true: "present"}[present], func(t *testing.T) {
			root := nativeRPMQueryFixture(t)
			if present {
				rpmDatabaseMarkerFixture(t, root, nil)
			}
			s := holdNativeRPMQueryFixture(t, root)
			if present {
				image, ok := s.images[rpmMarkerFixturePath]
				if !ok || image.Path != rpmMarkerFixturePath || image.Identity.Size != 0 || image.Identity.Mode != 0644 || image.Identity.Links != 1 || image.SHA256 != apkTransitionDigest(nil) || s.files[rpmMarkerFixturePath] == nil {
					t.Fatal("protected native marker was omitted from retained proof")
				}
				copy := t.TempDir()
				if err := s.copy(t.Context(), copy); err != nil {
					t.Fatal(err)
				}
				if data, err := os.ReadFile(nativeRPMQueryLogical(copy, rpmMarkerFixturePath)); err != nil || len(data) != 0 {
					t.Fatal("private snapshot lost exact marker bytes", err)
				}
			} else if !s.absent[rpmMarkerFixturePath] || s.files[rpmMarkerFixturePath] != nil {
				t.Fatal("native marker absence was not retained")
			}
			if err := s.revalidate(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNativeRPMDatabaseMarkerRejectsUnsafeInputs(t *testing.T) {
	for _, mode := range []string{"content", "writable", "hardlink", "symlink", "directory"} {
		t.Run(mode, func(t *testing.T) {
			root := nativeRPMQueryFixture(t)
			path := rpmDatabaseMarkerFixture(t, root, nil)
			var err error
			switch mode {
			case "content":
				err = os.WriteFile(path, []byte("unexpected"), 0600)
			case "writable":
				err = os.Chmod(path, 0666) // #nosec G302 -- Deliberately insecure marker in a private rejection fixture.
			case "hardlink":
				err = os.Link(path, filepath.Join(root, "marker-alias"))
			case "symlink", "directory":
				if err = os.Remove(path); err == nil {
					if mode == "symlink" {
						err = os.Symlink("rpmdb.sqlite", path)
					} else {
						err = os.Mkdir(path, 0700)
					}
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			s, err := holdNativeRPMQuerySource(t.Context(), root, rpmIdentityFixtureUint32(os.Geteuid()), rpmIdentityFixtureUint32(os.Getegid()))
			if s != nil {
				_ = s.close()
			}
			if err == nil {
				t.Fatal("unsafe native marker was ignored")
			}
		})
	}
}

func TestNativeRPMDatabaseMarkerChangesInvalidateCustody(t *testing.T) {
	for _, mode := range []string{"create", "replace", "remove", "write"} {
		t.Run(mode, func(t *testing.T) {
			root := nativeRPMQueryFixture(t)
			path := nativeRPMQueryLogical(root, rpmMarkerFixturePath)
			if mode != "create" {
				rpmDatabaseMarkerFixture(t, root, nil)
			}
			s := holdNativeRPMQueryFixture(t, root)
			if mode == "replace" || mode == "remove" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			if mode != "remove" {
				data := []byte(nil)
				if mode == "write" {
					data = []byte("changed")
				}
				rpmDatabaseMarkerFixture(t, root, data)
			}
			if err := s.revalidate(t.Context()); err == nil {
				t.Fatal("native marker change retained authority")
			}
		})
	}
}
