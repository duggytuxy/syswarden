//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestActivationOpenRCCroniePIDMountParser(t *testing.T) {
	valid := "64 1 0:39 /subvolume /fixture rw,relatime shared:2 - btrfs /dev/example rw\n"
	for _, item := range []struct {
		name, wire string
		id         uint64
		valid      bool
	}{
		{"exact", valid, 64, true},
		{"literal-source-dash", strings.Replace(valid, "/dev/example", "-", 1), 64, true},
		{"misplaced-prefix-separator", strings.Replace(valid, "rw,relatime", "-", 1), 64, false},
		{"escaped-path", strings.Replace(valid, "/fixture", "/with\\040space", 1), 64, true},
		{"foreign-id-same-device", valid, 65, false},
		{"duplicate-id", valid + valid, 64, false},
		{"absent", "", 64, false},
		{"truncated", strings.TrimSuffix(valid, "\n"), 64, false},
		{"empty-line", valid + "\n", 64, false},
		{"nul", valid + "\x00\n", 64, false},
		{"carriage-return", strings.ReplaceAll(valid, "\n", "\r\n"), 64, false},
		{"tab-separator", strings.Replace(valid, "64 ", "64\t", 1), 64, false},
		{"zero-id", strings.Replace(valid, "64 ", "0 ", 1), 64, false},
		{"leading-zero-id", strings.Replace(valid, "64 ", "064 ", 1), 64, false},
		{"overflow-id", strings.Replace(valid, "64 ", "2147483648 ", 1), 64, false},
		{"invalid-parent", strings.Replace(valid, "64 1 ", "64 0 ", 1), 64, false},
		{"hex-device", strings.Replace(valid, "0:39", "00:27", 1), 64, false},
		{"overflow-device", strings.Replace(valid, "0:39", "0:4294967296", 1), 64, false},
		{"invalid-device", strings.Replace(valid, "0:39", "0:39:1", 1), 64, false},
		{"missing-separator", strings.Replace(valid, " - ", " ", 1), 64, false},
		{"duplicate-separator", strings.Replace(valid, " - ", " - - ", 1), 64, false},
		{"extra-tail", strings.TrimSuffix(valid, "\n") + " extra\n", 64, false},
		{"empty-field", strings.Replace(valid, " /fixture ", "  /fixture ", 1), 64, false},
		{"relative-root", strings.Replace(valid, "/subvolume", "subvolume", 1), 64, false},
		{"bad-path-escape", strings.Replace(valid, "/fixture", "/bad\\041path", 1), 64, false},
		{"row-limit", strings.Repeat(valid, activationCronieMountRowsLimit+1), 64, false},
		{"byte-limit", strings.Repeat("x", removalMountInfoLimit) + "\n", 64, false},
	} {
		t.Run(item.name, func(t *testing.T) {
			value, err := parseActivationCronieMountRow([]byte(item.wire), item.id)
			if item.valid {
				if err != nil || value.mountID != 64 || value.device != unix.Mkdev(0, 39) {
					t.Fatal("valid mount mapping refused", value, err)
				}
			} else if err == nil {
				t.Fatal("ambiguous mount mapping accepted", value)
			}
		})
	}
}

func TestActivationOpenRCCroniePIDMountRequiresStatxID(t *testing.T) {
	for _, value := range []unix.Statx_t{{}, {Mnt_id: 64}, {Mask: unix.STATX_MNT_ID}, {Mask: unix.STATX_MNT_ID, Mnt_id: 1 << 31}} {
		if _, err := activationCronieMountID(value); err == nil {
			t.Fatal("missing kernel mount ID was defaulted", value)
		}
	}
	if id, err := activationCronieMountID(unix.Statx_t{Mask: unix.STATX_MNT_ID, Mnt_id: 64}); err != nil || id != 64 {
		t.Fatal(id, err)
	}
}

func TestActivationOpenRCCroniePIDMountBtrfsDeviceDomains(t *testing.T) {
	// This parser counterexample deliberately uses different subvolume/stat and
	// superblock/lock devices. The separate kernel test covers actual mounts.
	expected := &syscall.Stat_t{Dev: unix.Mkdev(0, 57), Ino: 800, Mode: unix.S_IFREG | 0644, Nlink: 1, Size: 5}
	mount, err := parseActivationCronieMountRow([]byte("64 1 0:39 /subvolume /fixture rw - btrfs /dev/example rw\n"), 64)
	if err != nil {
		t.Fatal(err)
	}
	wire := activationCroniePIDLockFixture(expected, "1460", mount)
	if _, err := activationCroniePIDFileLock(wire, "1460", expected, mount); err != nil {
		t.Fatal("independently mapped superblock device refused", err)
	}
	wrong := strings.Replace(wire, "00:27:800", "00:39:800", 1)
	if _, err := activationCroniePIDFileLock(wrong, "1460", expected, mount); err == nil {
		t.Fatal("stat device substituted for independently mapped lock device")
	}
	actual := unix.Stat_t{Dev: expected.Dev + 1, Ino: expected.Ino, Mode: expected.Mode, Nlink: expected.Nlink, Size: expected.Size}
	if activationCroniePIDFileIdentity(actual, expected) {
		t.Fatal("same inode number on a foreign stat device was accepted")
	}
}

func TestActivationOpenRCCroniePIDMountChangedOriginal(t *testing.T) {
	for _, kind := range []string{"mount-row", "missing-mount", "truncated-mount", "duplicate-mount", "namespace-type", "namespace-replaced", "descriptor-replaced", "descriptor-missing", "held-anchor-closed", "named-mount-changed", "target-mount-changed", "evidence-mount-changed", "namespace-parent-replaced", "namespace-link-regular", "descriptor-link-regular"} {
		t.Run(kind, func(t *testing.T) {
			f := activationCroniePIDFileFixture(t, "1.37.0-r20")
			root, err := os.OpenRoot(f.host.root)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			process, err := f.proc.OpenRoot("42")
			if err != nil {
				t.Fatal(err)
			}
			defer process.Close()
			descriptors, err := process.Open("fd")
			if err != nil {
				t.Fatal(err)
			}
			defer descriptors.Close()
			info, err := os.Stat(filepath.Join(f.host.root, "run/crond.pid"))
			if err != nil {
				t.Fatal(err)
			}
			owner, err := captureActivationCroniePIDMount(root, process, descriptors, "3", info.Sys().(*syscall.Stat_t))
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			switch kind {
			case "mount-row":
				err = os.WriteFile(filepath.Join(f.process, "mountinfo"), []byte(strings.Replace(f.mount.row, " rw", " ro", 1)+"\n"), 0600)
			case "missing-mount":
				err = os.WriteFile(filepath.Join(f.process, "mountinfo"), []byte("1 2 0:1 / /other rw - tmpfs tmpfs rw\n"), 0600)
			case "truncated-mount":
				err = os.WriteFile(filepath.Join(f.process, "mountinfo"), []byte(f.mount.row), 0600)
			case "duplicate-mount":
				err = os.WriteFile(filepath.Join(f.process, "mountinfo"), []byte(f.mount.row+"\n"+f.mount.row+"\n"), 0600)
			case "namespace-type", "namespace-replaced":
				if err = os.Remove(filepath.Join(f.process, "ns/mnt")); err == nil {
					err = os.Symlink("/proc/self/ns/net", filepath.Join(f.process, "ns/mnt"))
				}
			case "descriptor-replaced":
				foreign := filepath.Join(f.host.root, "run/foreign.pid")
				if err = writeSystemTestFileAt(f.host.root, "run/foreign.pid", []byte("42\n"), 0644); err == nil {
					err = os.Remove(f.descriptor)
				}
				if err == nil {
					err = os.Symlink(foreign, f.descriptor)
				}
			case "descriptor-missing":
				err = os.Remove(f.descriptor)
			case "namespace-parent-replaced":
				if err = os.Rename(filepath.Join(f.process, "ns"), filepath.Join(f.process, "old-ns")); err == nil {
					err = os.Mkdir(filepath.Join(f.process, "ns"), 0700)
				}
				if err == nil {
					err = os.Symlink("/proc/self/ns/mnt", filepath.Join(f.process, "ns/mnt"))
				}
			case "namespace-link-regular":
				if err = os.Remove(filepath.Join(f.process, "ns/mnt")); err == nil {
					err = os.WriteFile(filepath.Join(f.process, "ns/mnt"), []byte("foreign"), 0600)
				}
			case "descriptor-link-regular":
				if err = os.Remove(f.descriptor); err == nil {
					err = writeSystemTestFileAt(f.process, "fd/3", []byte("42\n"), 0644)
				}
			case "held-anchor-closed":
				err = owner.anchor.Close()
			case "named-mount-changed":
				owner.namedMountID++
			case "target-mount-changed":
				owner.binding.mountID++
			case "evidence-mount-changed":
				owner.procMountID++
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind == "namespace-type" {
				if other, err := captureActivationCroniePIDMount(root, process, descriptors, "3", info.Sys().(*syscall.Stat_t)); err == nil || other != nil {
					if other != nil {
						_ = other.Close()
					}
					t.Fatal("non-mount namespace object accepted", err)
				}
			}
			if err := owner.Revalidate(); err == nil {
				t.Fatal("original mount or descriptor change was accepted", kind)
			}
		})
	}
}

func TestActivationOpenRCCroniePIDMountKernelObject(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		name := "retained"
		if replaced {
			name = "descriptor-reuse"
		}
		t.Run(name, func(t *testing.T) {
			host := t.TempDir()
			if err := os.Mkdir(filepath.Join(host, "run"), 0700); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(host)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			file, err := openSystemTestFileAt(host, "run/crond.pid", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0644)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if err := file.Chmod(0644); err != nil {
				t.Fatal(err)
			} // #nosec G302 -- Exact production pidfile metadata inside the private temporary fixture.
			if _, err := file.WriteString(strconv.Itoa(os.Getpid()) + "\n"); err != nil {
				t.Fatal(err)
			}
			if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			info, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			process, err := os.OpenRoot("/proc/self")
			if err != nil {
				t.Fatal(err)
			}
			defer process.Close()
			descriptors, err := process.Open("fd")
			if err != nil {
				t.Fatal(err)
			}
			defer descriptors.Close()
			number := strconv.FormatUint(uint64(file.Fd()), 10)
			owner, err := captureActivationCroniePIDMount(root, process, descriptors, number, info.Sys().(*syscall.Stat_t))
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			flags, err := unix.FcntlInt(owner.anchor.Fd(), unix.F_GETFL, 0)
			if err != nil || flags&unix.O_PATH == 0 {
				t.Fatal("anchor is not O_PATH", flags, err)
			}
			if _, err := unix.Read(int(owner.anchor.Fd()), make([]byte, 1)); !errors.Is(err, unix.EBADF) {
				t.Fatal("O_PATH unexpectedly permits target reads", err)
			}
			var filesystem unix.Statfs_t
			if err := unix.Fstatfs(int(owner.anchor.Fd()), &filesystem); err != nil {
				t.Fatal(err)
			}
			t.Logf("kernel filesystem=%x stat_device=%x mount_device=%x mount_id=%d", filesystem.Type, info.Sys().(*syscall.Stat_t).Dev, owner.binding.device, owner.binding.mountID)
			readLock := func() string {
				t.Helper()
				raw, err := readBoundedFirewallRemovalProcFile(process, "fdinfo/"+number, 4096)
				if err != nil {
					t.Fatal(err)
				}
				proof, err := activationCroniePIDFileLock(string(raw), strconv.Itoa(os.Getpid()), info.Sys().(*syscall.Stat_t), owner.binding)
				if err != nil {
					t.Fatal("actual kernel lock mapping refused", err)
				}
				return proof
			}
			before := readLock()
			if replaced {
				other, err := os.CreateTemp(t.TempDir(), "foreign")
				if err != nil {
					t.Fatal(err)
				}
				defer other.Close()
				if err := unix.Dup3(int(other.Fd()), int(file.Fd()), unix.O_CLOEXEC); err != nil {
					t.Fatal(err)
				}
				if err := owner.Revalidate(); err == nil {
					t.Fatal("reused original descriptor was accepted")
				}
				contender, err := openSystemTestFileAt(host, "run/crond.pid", os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer contender.Close()
				if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
					t.Fatal("O_PATH prolonged the original FLOCK after owner closure", err)
				}
			} else {
				if err := owner.Close(); err != nil {
					t.Fatal(err)
				}
				if after := readLock(); after != before {
					t.Fatal("O_PATH observation changed the original lock", before, after)
				}
			}
		})
	}
}

// Model the two independently captured mount instances without inventing a
// production test hook or requiring a host mount-namespace mutation.
func TestActivationOpenRCCroniePIDMountDistinctNamespaces(t *testing.T) {
	original := activationCroniePIDMountIDs{named: 65, target: 94}
	row, err := parseActivationCronieMountRow([]byte("94 1 0:39 /subvolume /daemon rw - btrfs /dev/example rw\n"), original.target)
	if err != nil {
		t.Fatal(err)
	}
	expected := &syscall.Stat_t{Dev: unix.Mkdev(0, 57), Ino: 800, Mode: unix.S_IFREG | 0644, Nlink: 1, Size: 5}
	actual := unix.Stat_t{Dev: expected.Dev, Ino: expected.Ino, Mode: expected.Mode, Nlink: expected.Nlink, Size: expected.Size}
	if !activationCroniePIDFileIdentity(actual, expected) {
		t.Fatal("exact cross-namespace inode refused")
	}
	if err := original.check(activationCroniePIDMountIDs{named: 65, target: 94}); err != nil {
		t.Fatal("stable distinct mount IDs refused", err)
	}
	if _, err := activationCroniePIDFileLock(activationCroniePIDLockFixture(expected, "1460", row), "1460", expected, row); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []activationCroniePIDMountIDs{{named: 66, target: 94}, {named: 65, target: 95}, {named: 94, target: 94}, {named: 65, target: 65}} {
		if err := original.check(changed); err == nil {
			t.Fatal("mount instance substitution accepted", changed)
		}
	}
	if _, err := parseActivationCronieMountRow([]byte(row.row+"\n"), original.named); err == nil {
		t.Fatal("observer mount selected in daemon namespace")
	}
}

func TestActivationOpenRCCronieProcEvidenceMount(t *testing.T) {
	// Use an actual kernel leaf and an injected different expected mount ID.
	// This exercises the opened-file guard without mounting on the host.
	process, err := os.OpenRoot("/proc/self")
	if err != nil {
		t.Fatal(err)
	}
	defer process.Close()
	mountID, err := activationCronieRootMount(process)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readActivationCronieProcFile(process, "mountinfo", removalMountInfoLimit, mountID); err != nil {
		t.Fatal("original kernel evidence leaf refused", err)
	}
	if _, err := readActivationCronieProcFile(process, "mountinfo", removalMountInfoLimit, mountID+1); err == nil {
		t.Fatal("foreign evidence leaf mount accepted")
	}
	if _, err := readActivationCronieProcFile(process, "../mountinfo", removalMountInfoLimit, mountID); err == nil {
		t.Fatal("unbounded evidence path accepted")
	}
}

func TestActivationOpenRCCronieProcMagicLinkMount(t *testing.T) {
	process, err := os.Open("/proc/self")
	if err != nil {
		t.Fatal(err)
	}
	defer process.Close()
	mountID, err := activationCronieDescriptorMount(int(process.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := os.Open("/proc/self/ns")
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	if err := checkActivationCronieProcDirectory(process, "ns", ns, mountID); err != nil {
		t.Fatal(err)
	}
	if err := checkActivationCronieProcLink(ns, "mnt", mountID); err != nil {
		t.Fatal("kernel namespace magic link refused", err)
	}
	if err := checkActivationCronieProcLink(ns, "mnt", mountID+1); err == nil {
		t.Fatal("foreign magic-link mount accepted")
	}
	if err := checkActivationCronieProcDirectory(process, "ns", ns, mountID+1); err == nil {
		t.Fatal("foreign magic-link parent mount accepted")
	}
}
