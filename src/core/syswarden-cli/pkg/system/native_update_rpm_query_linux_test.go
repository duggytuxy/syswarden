//go:build linux

package system

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func nativeRPMQueryFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, path := range []string{"usr/lib/sysimage/rpm", "var/lib/dnf"} {
		if err := os.MkdirAll(filepath.Join(root, path), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			t.Fatal(err)
		}
	}
	for _, path := range []string{"usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/dnf/history.sqlite"} {
		script := `import sqlite3,os,sys
c=sqlite3.connect(sys.argv[1]);c.execute("pragma journal_mode=wal");c.execute("pragma wal_autocheckpoint=0");c.execute("create table witness(value)");c.execute("insert into witness values ('committed native state')");c.commit();os._exit(0)`
		command := exec.Command("/usr/bin/python3", "-I", "-B", "-c", script, filepath.Join(root, path)) // #nosec G204 -- fixed local SQLite fixture and private test path
		if wire, err := command.CombinedOutput(); err != nil {
			t.Fatalf("SQLite fixture: %v %s", err, wire)
		}
		if info, err := os.Stat(filepath.Join(root, path) + "-wal"); err != nil || info.Size() == 0 {
			t.Fatal("committed WAL fixture is absent", err)
		}
	}
	return root
}
func holdNativeRPMQueryFixture(t *testing.T, root string) *nativeRPMQuerySource {
	t.Helper()
	s, err := holdNativeRPMQuerySource(t.Context(), root, uint32(os.Geteuid()), uint32(os.Getegid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.close(); err != nil {
			t.Error(err)
		}
	})
	return s
}
func TestNativeRPMQuerySnapshotKeepsCommittedWALAndSourceCustody(t *testing.T) {
	root := nativeRPMQueryFixture(t)
	s := holdNativeRPMQueryFixture(t, root)
	copy := t.TempDir()
	if err := s.copy(t.Context(), copy); err != nil {
		t.Fatal(err)
	}
	for name, image := range s.images {
		before, err := os.ReadFile(nativeRPMQueryLogical(root, name))
		if err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(nativeRPMQueryLogical(copy, name))
		if err != nil || !bytes.Equal(before, after) || int64(len(after)) != image.Identity.Size {
			t.Fatal("snapshot lost exact main/WAL/SHM", name, err)
		}
		flags, err := unix.FcntlInt(s.files[name].Fd(), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("live database descriptor can escape through exec", name, err)
		}
	}
	script := `import sqlite3,sys
c=sqlite3.connect(sys.argv[1]);assert c.execute("select value from witness").fetchall()==[("committed native state",)];c.close()`
	for _, name := range []string{"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/dnf/history.sqlite"} {
		command := exec.Command("/usr/bin/python3", "-I", "-B", "-c", script, nativeRPMQueryLogical(copy, name)) // #nosec G204 -- query only the separately held private snapshot
		if wire, err := command.CombinedOutput(); err != nil {
			t.Fatalf("native SQLite rejected copied committed WAL: %v %s", err, wire)
		}
	}
	if err := s.revalidate(t.Context()); err != nil {
		t.Fatal("query of private copy changed live source", err)
	}
}
func TestNativeRPMQueryOFDLocksConflictWithRealSQLiteConnection(t *testing.T) {
	root := nativeRPMQueryFixture(t)
	script := `import sqlite3,sys
c=sqlite3.connect(sys.argv[1],timeout=0);c.execute("BEGIN");c.execute("select * from witness").fetchall();print("HELD",flush=True);sys.stdin.readline();c.close()`
	for _, name := range []string{"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/dnf/history.sqlite"} {
		t.Run(filepath.Base(name), func(t *testing.T) {
			command := exec.Command("/usr/bin/python3", "-I", "-B", "-c", script, nativeRPMQueryLogical(root, name)) // #nosec G204 -- actual local SQLite connection inside the marked test fixture
			stdout, err := command.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdin, err := command.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = command.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cleanupErr := stdin.Close(); cleanupErr != nil {
					t.Error("private fixture cleanup:", cleanupErr)
				}
				if err := command.Wait(); err != nil {
					t.Error(err)
				}
			}()
			line, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil || line != "HELD\n" {
				t.Fatal("native SQLite did not acquire its lock", line, err)
			}
			held, err := holdNativeRPMQuerySource(t.Context(), root, uint32(os.Geteuid()), uint32(os.Getegid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			if held != nil {
				if cleanupErr := held.close(); cleanupErr != nil {
					t.Error("private fixture cleanup:", cleanupErr)
				}
			}
			if err == nil {
				t.Fatal("active native SQLite connection escaped snapshot exclusion")
			}
		})
	}
}
func TestNativeRPMQueryRetainedLocksRefuseNewSQLiteReader(t *testing.T) {
	root := nativeRPMQueryFixture(t)
	s := holdNativeRPMQueryFixture(t, root)
	script := `import sqlite3,sys
try:
 c=sqlite3.connect(sys.argv[1],timeout=0);c.execute("select * from witness").fetchall()
except sqlite3.OperationalError as e:
 if "locked" not in str(e):raise
 print("LOCKED")
else:raise RuntimeError("native lock was bypassed")`
	command := exec.Command("/usr/bin/python3", "-I", "-B", "-c", script, nativeRPMQueryLogical(root, "/var/lib/dnf/history.sqlite")) // #nosec G204 -- private test-only native lock contention
	if wire, err := command.CombinedOutput(); err != nil || string(wire) != "LOCKED\n" {
		t.Fatal("retained OFD locks did not exclude native SQLite", err, string(wire))
	}
	// Even a rejected native opener may generate CLOSE_WRITE. Conservatively
	// refuse that interval rather than treating the attempted actor as harmless.
	if err := s.revalidate(t.Context()); err == nil {
		t.Fatal("concurrent native opener was not observed")
	}
}
func TestNativeRPMQuerySnapshotRefusesSidecarAndParentDrift(t *testing.T) {
	for _, variant := range []string{"wal-byte", "same-byte-inode", "parent-swap", "new-journal", "missing-main", "hardlink", "symlink", "unsafe-mode", "cancelled"} {
		t.Run(variant, func(t *testing.T) {
			root := nativeRPMQueryFixture(t)
			path := nativeRPMQueryLogical(root, "/var/lib/dnf/history.sqlite")
			if variant == "missing-main" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			if variant == "hardlink" {
				if err := os.Link(path, path+".other"); err != nil {
					t.Fatal(err)
				}
			}
			if variant == "symlink" {
				if err := os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+".original", path); err != nil {
					t.Fatal(err)
				}
			}
			if variant == "unsafe-mode" {
				if err := os.Chmod(path, 0666); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			}
			s, err := holdNativeRPMQuerySource(t.Context(), root, uint32(os.Geteuid()), uint32(os.Getegid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			if variant == "missing-main" || variant == "hardlink" || variant == "symlink" || variant == "unsafe-mode" {
				if s != nil {
					if cleanupErr := s.close(); cleanupErr != nil {
						t.Error("private fixture cleanup:", cleanupErr)
					}
				}
				if err == nil {
					t.Fatal("unsafe source admitted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			ctx := t.Context()
			switch variant {
			case "wal-byte":
				f, err := os.OpenFile(path+"-wal", os.O_WRONLY|os.O_APPEND, 0) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.Write([]byte("preserved external mutation")); err != nil {
					t.Fatal(err)
				}
				if cleanupErr := f.Close(); cleanupErr != nil {
					t.Error("private fixture cleanup:", cleanupErr)
				}
			case "same-byte-inode":
				wire, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				if err = os.Rename(path, path+".displaced"); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path, wire, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal(err)
				}
			case "parent-swap":
				parent := filepath.Dir(path)
				if err = os.Rename(parent, parent+".displaced"); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(parent, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "new-journal":
				if err = os.WriteFile(path+"-journal", []byte("ambiguous native recovery"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			target := t.TempDir()
			if err = s.copy(ctx, target); err == nil {
				t.Fatal("changed source reached private copy")
			}
			entries, err := os.ReadDir(target)
			if err != nil || len(entries) != 0 {
				t.Fatal("refused snapshot created partial query authority", err)
			}
		})
	}
}

// Native qualification invokes this exact opt-in helper in a disposable root
// guest. Skipping the privileged helper in ordinary tests is not confinement
// evidence and must never be counted as native acceptance.
func TestNativeRPMQueryConfinementProcess(t *testing.T) {
	if os.Getenv("SYSWARDEN_NATIVE_RPM_QUERY_CONFINEMENT") != "1" {
		t.Skip("requires separately qualified disposable root guest")
	}
	nativeRPMQueryRequireDisposableAlma(t)
	scratch := os.Getenv("SYSWARDEN_NATIVE_RPM_QUERY_SCRATCH")
	outside := os.Getenv("SYSWARDEN_NATIVE_RPM_QUERY_OUTSIDE")
	if scratch != "/run/syswarden-rpm-query-fixture" || outside != "/root/lab/confinement-administrator" {
		t.Fatal("missing private confinement fixture")
	}
	f, err := os.Open(scratch) // #nosec G304 G703 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	oldNet, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(outside) // #nosec G304 G703 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
	if err != nil {
		t.Fatal(err)
	}
	if err = confineNativeRPMQueryScratch(scratch, int(f.Fd())); err != nil {
		t.Fatal(err)
	}
	newNet, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil || newNet == oldNet {
		t.Fatal("network namespace was shared", err)
	}
	attempts := []func() error{
		func() error { return os.WriteFile(outside, []byte("must refuse"), 0600) }, // #nosec G703 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
		func() error { return os.Chmod(outside, 0777) },                            // #nosec G302 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
		func() error { return os.Chown(outside, 1, 1) },                            // #nosec G703 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
		func() error { return os.Remove(outside) },                                 // #nosec G703 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
		func() error { return os.Mkdir(outside+".directory", 0700) },               // #nosec G703 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
		func() error { return unix.Setxattr(outside, "user.syswarden-test", []byte("no"), 0) },
		func() error { return unix.Mount("", "/", "", unix.MS_REMOUNT, "") },
	}
	for index, attempt := range attempts {
		if err := attempt(); err == nil || !errors.Is(err, syscall.EROFS) && !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) {
			t.Fatal("outside mutation was not refused", index, err)
		}
	}
	if after, err := os.ReadFile(outside); err != nil || !bytes.Equal(after, original) { // #nosec G304 G703 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
		t.Fatal("outside bytes changed", err)
	}
	if err = os.WriteFile(filepath.Join(scratch, "private-write"), []byte("allowed private output"), 0600); err != nil { // #nosec G703 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
		t.Fatal("private scratch was not writable", err)
	}
	status, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"CapPrm:\t0000000000000000", "CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t1"} {
		if !bytes.Contains(status, []byte(needle)) {
			t.Fatal("query retained privilege", needle)
		}
	}
}

func TestNativeRPMQuerySHMLockIndependentlyExcludesRealWALReader(t *testing.T) {
	root := nativeRPMQueryFixture(t)
	source := holdNativeRPMQueryFixture(t, root)
	name := "/var/lib/dnf/history.sqlite"
	// Deliberately remove only the main-file lock in this fixture. Production
	// never does this; the actual SQLite reader must still conflict on SHM.
	unlocked := unix.Flock_t{Type: unix.F_UNLCK, Whence: 0, Start: 0, Len: 0}
	if err := unix.FcntlFlock(source.files[name].Fd(), unix.F_OFD_SETLK, &unlocked); err != nil {
		t.Fatal(err)
	}
	script := `import sqlite3,sys
try:
 c=sqlite3.connect(sys.argv[1],timeout=0);c.execute("select * from witness").fetchall()
except sqlite3.OperationalError as e:
 if e.sqlite_errorcode not in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_PROTOCOL):raise
 print("SHM_LOCKED",e.sqlite_errorcode)
else:raise RuntimeError("retained SHM lock was bypassed")`
	command := exec.Command("/usr/bin/python3", "-I", "-B", "-c", script, nativeRPMQueryLogical(root, name)) // #nosec G204 -- actual SQLite reads only the private synthetic database
	if output, err := command.CombinedOutput(); err != nil || string(output) != "SHM_LOCKED 5\n" && string(output) != "SHM_LOCKED 15\n" {
		t.Fatal("main-independent SHM exclusion failed", err, string(output))
	}
}

// Every privileged oracle has an internal gate, independent of its launcher.
// Opt-in environment variables alone never authorize host-native operations.
func nativeRPMQueryRequireDisposableAlma(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("requires disposable Alma AMD64 guest root")
	}
	fixed := map[string]string{"/sys/class/dmi/id/product_name": "SysWarden Alma Native Oracle", "/sys/class/dmi/id/sys_vendor": "SysWarden Local Validation"}
	for name, expected := range fixed {
		wire, err := os.ReadFile(name) // #nosec G304 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
		if err != nil || strings.TrimSpace(string(wire)) != expected {
			t.Fatal("disposable Alma identity mismatch", name, err)
		}
	}
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil || unix.ByteSliceToString(uts.Release[:]) != "6.12.0-211.69.1.el10_2.x86_64" || unix.ByteSliceToString(uts.Machine[:]) != "x86_64" {
		t.Fatal("unqualified Alma kernel", err)
	}
	for _, name := range []string{"/run/systemd/container", "/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("native oracle refuses container context", name, err)
		}
	}
	if err := nativeRPMQueryParents("/", "/root/lab/vm-uuid", 0, 0); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile("/root/lab/vm-uuid", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = nativeRPMQueryInfo(info, 0, 0, false); err != nil || info.Size() != 37 {
		t.Fatal("unsafe guest UUID fixture", err)
	}
	wire, err := os.ReadFile("/root/lab/vm-uuid")
	if err != nil {
		t.Fatal(err)
	}
	uuid := strings.TrimSuffix(string(wire), "\n")
	if len(uuid) != 36 || uuid[8] != '-' || uuid[13] != '-' || uuid[18] != '-' || uuid[23] != '-' || strings.Trim(uuid, "0123456789abcdef-") != "" {
		t.Fatal("malformed guest UUID")
	}
	current, err := os.Lstat("/root/lab/vm-uuid")
	if err != nil || !os.SameFile(info, current) {
		t.Fatal("guest UUID changed", err)
	}
	product, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil || strings.ToLower(strings.TrimSpace(string(product))) != uuid {
		t.Fatal("guest UUID does not match DMI", err)
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, token := range strings.Fields(string(cmdline)) {
		if strings.HasPrefix(token, "syswarden_alma_oracle=") {
			found++
			if token != "syswarden_alma_oracle="+uuid {
				t.Fatal("guest command line UUID differs")
			}
		}
	}
	if found != 1 {
		t.Fatal("guest command line lacks unique oracle UUID")
	}
	if wire, err := os.ReadFile("/sys/fs/selinux/enforce"); err != nil || string(wire) != "1" {
		t.Fatal("guest SELinux is not enforcing", err)
	}
}

func TestNativeRPMQueryReopenRequiresExactDirectoryWithoutAliases(t *testing.T) {
	for _, variant := range []string{"same", "replaced", "final-symlink", "ancestor-symlink"} {
		t.Run(variant, func(t *testing.T) {
			root := t.TempDir()
			scratch := filepath.Join(root, "scratch")
			if err := os.Mkdir(scratch, 0700); err != nil {
				t.Fatal(err)
			}
			original, err := os.Open(scratch) // #nosec G304 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
			if err != nil {
				t.Fatal(err)
			}
			defer original.Close()
			selected := scratch
			switch variant {
			case "replaced":
				if err = os.Rename(scratch, scratch+".original"); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(scratch, 0700); err != nil {
					t.Fatal(err)
				}
			case "final-symlink":
				selected = scratch + ".alias"
				if err = os.Symlink(scratch, selected); err != nil {
					t.Fatal(err)
				}
			case "ancestor-symlink":
				if err = os.Symlink(root, root+".alias"); err != nil {
					t.Fatal(err)
				}
				defer os.Remove(root + ".alias")
				selected = filepath.Join(root+".alias", "scratch")
			}
			fd, err := reopenNativeRPMQueryScratch(selected, int(original.Fd()))
			if fd >= 0 {
				defer unix.Close(fd)
			}
			if variant != "same" {
				if err == nil {
					t.Fatal("substituted scratch accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
			if err != nil || flags&unix.FD_CLOEXEC == 0 {
				t.Fatal("reopened descriptor can escape", err)
			}
			flags, err = unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
			if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
				t.Fatal("reopened descriptor is writable", err)
			}
		})
	}
}
