//go:build linux

package system

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

type activationCroniePIDFixture struct {
	host                                    nativeOpenRCObserver
	core                                    nativeOpenRCCoreObserver
	proc                                    *os.Root
	process, executable, descriptor, fdinfo string
	mount                                   activationCronieMountRow
}

func activationCroniePIDFileFixture(t *testing.T, version string) activationCroniePIDFixture {
	t.Helper()
	host, core, _ := activationOpenRCDormantCronFixture(t, version)
	nativeOpenRCWrite(t, host, "run/crond.pid", "42\n", 0644)
	procPath := t.TempDir()
	process := filepath.Join(procPath, "42")
	for _, directory := range []string{process, filepath.Join(process, "fd"), filepath.Join(process, "fdinfo"), filepath.Join(process, "ns")} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/proc/self/ns/mnt", filepath.Join(process, "ns/mnt")); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(host.root, "usr/sbin/crond")
	if err := os.Symlink(executable, filepath.Join(process, "exe")); err != nil {
		t.Fatal(err)
	}
	uid := strconv.FormatUint(uint64(host.uid), 10)
	for name, content := range map[string]string{
		"stat": nativeOpenRCProcStat("42", "S", "100"), "cmdline": executable + "\x00-n\x00",
		"status": "Uid:\t" + strings.Join([]string{uid, uid, uid, uid}, "\t") + "\n",
	} {
		if err := os.WriteFile(filepath.Join(process, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	descriptor := filepath.Join(process, "fd", "3")
	if err := os.Symlink(filepath.Join(host.root, "run/crond.pid"), descriptor); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(filepath.Join(host.root, "run/crond.pid"))
	if err != nil {
		t.Fatal(err)
	}
	mount := activationCronieFixtureMount(t, filepath.Join(host.root, "run/crond.pid"))
	if err := os.WriteFile(filepath.Join(process, "mountinfo"), []byte(mount.row+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fdinfo := filepath.Join(process, "fdinfo", "3")
	if err := os.WriteFile(fdinfo, []byte(activationCroniePIDLockFixture(stat.Sys().(*syscall.Stat_t), "42", mount)), 0600); err != nil {
		t.Fatal(err)
	}
	proc, err := os.OpenRoot(procPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := proc.Close(); err != nil {
			t.Error(err)
		}
	})
	return activationCroniePIDFixture{host: host, core: core, proc: proc, process: process, executable: executable, descriptor: descriptor, fdinfo: fdinfo, mount: mount}
}

func activationCroniePIDLockFixture(stat *syscall.Stat_t, pid string, mount activationCronieMountRow) string {
	return fmt.Sprintf("pos:\t%d\nflags:\t02100002\nmnt_id:\t%d\nino:\t%d\nlock:\t1: FLOCK ADVISORY WRITE %s %02x:%02x:%d 0 EOF\n", stat.Size, mount.mountID, stat.Ino, pid, unix.Major(mount.device), unix.Minor(mount.device), stat.Ino)
}

func (f activationCroniePIDFixture) observe(t *testing.T) (activationOpenRCState, error) {
	t.Helper()
	return observeActivationOpenRCWith(t.Context(), "keep", f.host, f.core, func(r *nativeOpenRCRead) (string, error) {
		return observeActivationCronieAt(r, f.proc, f.executable)
	})
}

func TestActivationOpenRCCronieDaemonPIDFile(t *testing.T) {
	for _, kind := range []string{
		"stock-3.22", "stock-3.24", "absent", "foreign-pid", "leading-zero", "missing-newline", "extra-line", "oversized",
		"symlink", "hardlink", "writable", "wrong-mode", "writable-parent", "different-inode-same-bytes", "missing-descriptor",
		"duplicate-descriptor", "malformed-descriptor", "descriptor-limit", "missing-lock", "shared-lock", "foreign-lock-pid",
		"foreign-lock-inode", "wrong-lock-kind", "blocked-lock", "duplicate-lock", "oversized-fdinfo", "symlink-fdinfo",
		"stopped-process", "foreign-executable", "foreign-native-owner", "orphan-service", "enabled-service", "modified-service", "variant-service",
	} {
		t.Run(kind, func(t *testing.T) {
			version := "1.37.0-r20"
			if kind == "stock-3.24" {
				version = "1.37.0-r31"
			}
			fixture := activationCroniePIDFileFixture(t, version)
			pidfile := filepath.Join(fixture.host.root, "run/crond.pid")
			write := func(name, value string) {
				t.Helper()
				if err := os.WriteFile(name, []byte(value), 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal(err)
				}
			}
			remove := func(name string) {
				t.Helper()
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
			link := func(target, name string) {
				t.Helper()
				if err := os.Symlink(target, name); err != nil {
					t.Fatal(err)
				}
			}
			info, err := os.ReadFile(fixture.fdinfo)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "absent":
				remove(fixture.descriptor)
				remove(pidfile)
			case "foreign-pid":
				write(pidfile, "43\n")
			case "leading-zero":
				write(pidfile, "042\n")
			case "missing-newline":
				write(pidfile, "42")
			case "extra-line":
				write(pidfile, "42\n42\n")
			case "oversized":
				write(pidfile, strings.Repeat("4", 33))
			case "symlink":
				remove(pidfile)
				link("cronie.pid", pidfile)
			case "hardlink":
				if err := os.Link(pidfile, pidfile+".other"); err != nil {
					t.Fatal(err)
				}
			case "writable", "wrong-mode":
				mode := os.FileMode(0600)
				if kind == "writable" {
					mode = 0666
				}
				if err := os.Chmod(pidfile, mode); err != nil {
					t.Fatal(err)
				} // #nosec G302 -- refusal fixture
			case "writable-parent":
				if err := os.Chmod(filepath.Dir(pidfile), 0777); err != nil {
					t.Fatal(err)
				} // #nosec G302 -- refusal fixture
			case "different-inode-same-bytes":
				other := filepath.Join(fixture.host.root, "run/foreign.pid")
				nativeOpenRCWrite(t, fixture.host, "run/foreign.pid", "42\n", 0644)
				remove(fixture.descriptor)
				link(other, fixture.descriptor)
				// Leave forged fdinfo naming the approved inode. Only the actual
				// descriptor-to-inode binding distinguishes this counterexample.
			case "missing-descriptor":
				remove(fixture.descriptor)
			case "duplicate-descriptor":
				link(pidfile, filepath.Join(fixture.process, "fd", "4"))
			case "malformed-descriptor":
				remove(fixture.descriptor)
				link(pidfile, filepath.Join(fixture.process, "fd", "03"))
			case "descriptor-limit":
				for i := 10; i < 10+activationCronieDescriptorLimit; i++ {
					link(pidfile, filepath.Join(fixture.process, "fd", strconv.Itoa(i)))
				}
			case "missing-lock":
				write(fixture.fdinfo, strings.Split(string(info), "lock:")[0])
			case "shared-lock":
				write(fixture.fdinfo, strings.Replace(string(info), " WRITE ", " READ ", 1))
			case "foreign-lock-pid":
				write(fixture.fdinfo, strings.Replace(string(info), " WRITE 42 ", " WRITE 43 ", 1))
			case "foreign-lock-inode":
				write(fixture.fdinfo, strings.Replace(string(info), " 0 EOF", "9 0 EOF", 1))
			case "wrong-lock-kind":
				write(fixture.fdinfo, strings.Replace(string(info), "FLOCK", "POSIX", 1))
			case "blocked-lock":
				write(fixture.fdinfo, strings.Replace(string(info), "1: FLOCK", "1: -> FLOCK", 1))
			case "duplicate-lock":
				write(fixture.fdinfo, string(info)+"lock: 2: FLOCK ADVISORY WRITE 42 00:00:1 0 EOF\n")
			case "oversized-fdinfo":
				write(fixture.fdinfo, string(info)+strings.Repeat("x", 4097))
			case "symlink-fdinfo":
				other := fixture.fdinfo + ".other"
				if err := os.Rename(fixture.fdinfo, other); err != nil {
					t.Fatal(err)
				}
				link("3.other", fixture.fdinfo)
			case "stopped-process":
				write(filepath.Join(fixture.process, "stat"), nativeOpenRCProcStat("42", "T", "100"))
			case "foreign-executable":
				remove(filepath.Join(fixture.process, "exe"))
				link(filepath.Join(fixture.host.root, "usr/sbin/nft"), filepath.Join(fixture.process, "exe"))
			case "foreign-native-owner":
				db := string(activationOpenRCReadFixture(t, fixture.host, "lib/apk/db/installed"))
				nativeOpenRCWrite(t, fixture.host, "lib/apk/db/installed", strings.Replace(db, "P:cronie\n", "P:foreign\n", 1), 0644)
			case "orphan-service":
				remove(filepath.Join(fixture.host.root, "etc/init.d/crond"))
				remove(filepath.Join(fixture.host.root, "etc/conf.d/crond"))
			case "enabled-service":
				nativeOpenRCLink(t, fixture.host, "etc/runlevels/default/crond", "../../init.d/crond")
			case "modified-service":
				nativeOpenRCWrite(t, fixture.host, "etc/conf.d/crond", "CRON_OPTS=changed\n", 0644)
			case "variant-service":
				nativeOpenRCWrite(t, fixture.host, "etc/conf.d/crond.default", "# custom\n", 0644)
			}
			before, _ := os.ReadFile(pidfile) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			result, err := fixture.observe(t)
			positive := kind == "stock-3.22" || kind == "stock-3.24" || kind == "absent"
			if positive {
				if err != nil || result.ProofSHA256 == "" {
					t.Fatal("supported protected pidfile rejected", err)
				}
				again, err := fixture.observe(t)
				if err != nil || result.ProofSHA256 != again.ProofSHA256 {
					t.Fatal("stable pidfile proof changed", err)
				}
			} else if err == nil {
				t.Fatal("unsupported daemon pidfile or provider accepted")
			}
			after, _ := os.ReadFile(pidfile) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if string(before) != string(after) {
				t.Fatal("observation changed pidfile bytes")
			}
		})
	}
}

func TestActivationOpenRCCronieDaemonPIDFileChangedBetweenCaptures(t *testing.T) {
	for _, kind := range []string{"inode", "descriptor", "generation", "lock-lost"} {
		t.Run(kind, func(t *testing.T) {
			fixture := activationCroniePIDFileFixture(t, "1.37.0-r20")
			calls := 0
			_, err := observeActivationOpenRCWith(t.Context(), "keep", fixture.host, fixture.core, func(r *nativeOpenRCRead) (string, error) {
				proof, err := observeActivationCronieAt(r, fixture.proc, fixture.executable)
				if err != nil {
					return "", err
				}
				calls++
				if calls == 1 {
					switch kind {
					case "inode":
						name := filepath.Join(fixture.host.root, "run/crond.pid")
						if err := os.Rename(name, name+".previous"); err != nil {
							t.Fatal(err)
						}
						nativeOpenRCWrite(t, fixture.host, "run/crond.pid", "42\n", 0644)
						stat, err := os.Stat(name)
						if err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(fixture.fdinfo, []byte(activationCroniePIDLockFixture(stat.Sys().(*syscall.Stat_t), "42", fixture.mount)), 0600); err != nil {
							t.Fatal(err)
						}
					case "descriptor":
						if err := os.Rename(fixture.descriptor, filepath.Join(fixture.process, "fd", "4")); err != nil {
							t.Fatal(err)
						}
						if err := os.Rename(fixture.fdinfo, filepath.Join(fixture.process, "fdinfo", "4")); err != nil {
							t.Fatal(err)
						}
					case "generation":
						if err := os.WriteFile(filepath.Join(fixture.process, "stat"), []byte(nativeOpenRCProcStat("42", "S", "101")), 0600); err != nil {
							t.Fatal(err)
						}
					case "lock-lost":
						info, err := os.ReadFile(fixture.fdinfo)
						if err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(fixture.fdinfo, []byte(strings.Split(string(info), "lock:")[0]), 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
							t.Fatal(err)
						}
					}
				}
				return proof, nil
			})
			if err == nil {
				t.Fatal("changed runtime pidfile authority accepted")
			}
			if kind != "lock-lost" && !strings.Contains(err.Error(), "changed during observation") {
				t.Fatal("cross-capture change failed for an unrelated reason", err)
			}
		})
	}
}

func TestActivationOpenRCCronieDaemonPIDLockParser(t *testing.T) {
	expected := &syscall.Stat_t{Dev: unix.Mkdev(0, 24), Ino: 57, Size: 5}
	mount, err := parseActivationCronieMountRow([]byte("27 1 0:24 / /fixture rw - tmpfs tmpfs rw\n"), 27)
	if err != nil {
		t.Fatal(err)
	}
	valid := activationCroniePIDLockFixture(expected, "1460", mount)
	for _, item := range []struct {
		name, wire string
		valid      bool
	}{
		{"native", valid, true}, {"display-ordinal", strings.Replace(valid, "lock:\t1:", "lock:\t7:", 1), true},
		{"absent-mount", strings.Replace(valid, "mnt_id:\t27\n", "", 1), false}, {"duplicate-mount", valid + "mnt_id:\t27\n", false},
		{"foreign-mount-same-device", strings.Replace(valid, "mnt_id:\t27", "mnt_id:\t28", 1), false},
		{"absent-inode", strings.Replace(valid, "ino:\t57\n", "", 1), false}, {"duplicate-inode", valid + "ino:\t57\n", false},
		{"foreign-inode", strings.Replace(valid, "ino:\t57", "ino:\t58", 1), false}, {"foreign-device", strings.Replace(valid, "00:18:57", "00:19:57", 1), false},
		{"zero-ordinal", strings.Replace(valid, "lock:\t1:", "lock:\t0:", 1), false}, {"noncanonical-ordinal", strings.Replace(valid, "lock:\t1:", "lock:\t01:", 1), false},
		{"short-range", strings.Replace(valid, "0 EOF", "0 10", 1), false}, {"offset-range", strings.Replace(valid, "0 EOF", "1 EOF", 1), false},
		{"mandatory", strings.Replace(valid, "ADVISORY", "MANDATORY", 1), false}, {"foreign-pid", strings.Replace(valid, "WRITE 1460", "WRITE 1461", 1), false},
	} {
		t.Run(item.name, func(t *testing.T) {
			proof, err := activationCroniePIDFileLock(item.wire, "1460", expected, mount)
			if item.valid && (err != nil || proof != "FLOCK:ADVISORY:WRITE:1460:00:18:57:0:EOF") {
				t.Fatal("valid kernel lock rejected", err)
			}
			if !item.valid && err == nil {
				t.Fatal("ambiguous kernel lock accepted")
			}
		})
	}
}

// This owns only an inert temporary file and its own descriptor. It exercises
// real kernel fdinfo and FLOCK formatting without a child or service action.
func TestActivationOpenRCCronieDaemonPIDFileKernelLock(t *testing.T) {
	for _, kind := range []string{"exclusive", "shared", "unlocked"} {
		t.Run(kind, func(t *testing.T) {
			host, _, _ := activationOpenRCFixture(t)
			pid := strconv.Itoa(os.Getpid())
			nativeOpenRCWrite(t, host, "run/crond.pid", pid+"\n", 0644)
			file, err := os.OpenFile(filepath.Join(host.root, "run/crond.pid"), os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if kind != "unlocked" {
				operation := unix.LOCK_EX
				if kind == "shared" {
					operation = unix.LOCK_SH
				}
				if err := unix.Flock(int(file.Fd()), operation|unix.LOCK_NB); err != nil {
					t.Fatal(err)
				}
			}
			root, err := os.OpenRoot(host.root)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			process, err := os.OpenRoot("/proc/" + pid)
			if err != nil {
				t.Fatal(err)
			}
			defer process.Close()
			var filesystem unix.Statfs_t
			var actual unix.Stat_t
			if err := unix.Fstatfs(int(file.Fd()), &filesystem); err != nil {
				t.Fatal(err)
			}
			if err := unix.Fstat(int(file.Fd()), &actual); err != nil {
				t.Fatal(err)
			}
			binding := activationCronieFixtureMount(t, filepath.Join(host.root, "run/crond.pid"))
			raw, err := readBoundedFirewallRemovalProcFile(process, "fdinfo/"+strconv.FormatUint(uint64(file.Fd()), 10), 4096)
			if err != nil {
				t.Fatal(err)
			}
			lockDevice := "absent"
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(line, "lock:") {
					fields := strings.Fields(strings.TrimPrefix(line, "lock:"))
					if len(fields) != 8 {
						t.Fatal("unexpected actual kernel lock row", line)
					}
					lockDevice = fields[5]
				}
			}
			t.Logf("kernel kind=%s filesystem=%x stat_device=%d:%d inode=%d target_mount=%d selected_superblock=%d:%d actual_lock_device=%s", kind, filesystem.Type, unix.Major(actual.Dev), unix.Minor(actual.Dev), actual.Ino, binding.mountID, unix.Major(binding.device), unix.Minor(binding.device), lockDevice)
			r := &nativeOpenRCRead{host: host, root: root, proofs: make(map[string]nativeOpenRCProof)}
			err = observeActivationCroniePIDFile(r, process, pid)
			if kind == "exclusive" && (err != nil || r.proofs["cronie-daemon-pid-lock"].content == "") {
				t.Fatal("actual exclusive kernel lock rejected", err)
			}
			if kind != "exclusive" && err == nil {
				t.Fatal("missing exclusive kernel lock accepted")
			}
		})
	}
}

func activationCronieFixtureMount(t *testing.T, name string) activationCronieMountRow {
	t.Helper()
	fd, err := unix.Open(name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	id, err := activationCronieDescriptorMount(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := readProcRemovalMountInfo()
	if err != nil {
		t.Fatal(err)
	}
	binding, err := parseActivationCronieMountRow(raw, id)
	if err != nil {
		t.Fatal(err)
	}
	return binding
}
