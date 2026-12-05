//go:build linux

package system

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestRemovalPreservesForeignRuntimeEndpoints(t *testing.T) {
	uid, gid := systemTestIdentity(t)
	for _, endpoint := range []struct{ name, network string }{
		{"syswarden.sock", "unixgram"}, {"syswarden-control.sock", "unix"},
	} {
		t.Run(endpoint.name, func(t *testing.T) {
			base, err := os.MkdirTemp("", "sw-socket-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(base) })
			path := filepath.Join(base, endpoint.name)
			address := &net.UnixAddr{Name: path, Net: endpoint.network}
			if endpoint.network == "unixgram" {
				server, err := net.ListenUnixgram("unixgram", address)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = server.Close() })
			} else {
				server, err := net.ListenUnix("unix", address)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = server.Close() })
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := attestRuntimeSocketAbsentAt(path, uid, gid); err == nil {
				t.Fatal("removal accepted an administrator endpoint")
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("administrator endpoint changed: %v", err)
			}
			conn, err := net.DialUnix(endpoint.network, nil, address)
			if err != nil {
				t.Fatalf("administrator endpoint no longer accepts connections: %v", err)
			}
			_ = conn.Close()
		})
	}
}

func TestPackagedLauncherPreflightPreservesAdministratorAliases(t *testing.T) {
	uid, gid := systemTestIdentity(t)
	for _, alias := range []struct{ name, target string }{
		{"syswarden", "/opt/syswarden/bin/syswarden-cli"},
		{"syswarden-tui", "/opt/syswarden/bin/syswarden-tui"},
	} {
		for _, kind := range []string{"absent", "package", "redirected", "regular"} {
			t.Run(alias.name+"/"+kind, func(t *testing.T) {
				root := t.TempDir()
				parent := filepath.Join(root, "usr/local/bin")
				if err := mkdirAllSystemTestAt(root, "usr/local/bin", 0755); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(parent, alias.name)
				var err error
				switch kind {
				case "package":
					err = os.Symlink(alias.target, path)
				case "redirected":
					err = os.Symlink("/usr/local/sbin/admin-tool", path)
				case "regular":
					err = writeSystemTestFileAt(parent, alias.name, []byte("administrator launcher\n"), 0750)
				}
				if err != nil {
					t.Fatal(err)
				}
				before, beforeErr := os.Lstat(path)
				err = preflightPackagedLauncherPaths(root, uid, gid)
				if (err == nil) != (kind == "package" || kind == "absent") {
					t.Fatalf("unexpected launcher preflight: %v", err)
				}
				after, afterErr := os.Lstat(path)
				if kind == "absent" {
					if !os.IsNotExist(beforeErr) || !os.IsNotExist(afterErr) {
						t.Fatal("recovery created an absent alias")
					}
				} else if beforeErr != nil || afterErr != nil || !os.SameFile(before, after) {
					t.Fatal("preflight changed a launcher", beforeErr, afterErr)
				}
			})
		}
	}
}

func TestStandaloneRetirementPreservesRecreatedLauncher(t *testing.T) {
	uid, gid := systemTestIdentity(t)
	for _, existed := range []bool{false, true} {
		parent := t.TempDir()
		path := filepath.Join(parent, "syswarden")
		const target = "/opt/syswarden/bin/syswarden-cli"
		if existed {
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}
		original, err := openAttestedProductSymlink(path, target, uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(original.close)
		if existed {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := original.remove(); err == nil {
			t.Fatal("retirement adopted a same-target replacement launcher")
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) {
			t.Fatal("replacement launcher changed", err)
		}
	}
}
