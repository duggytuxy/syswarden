//go:build linux

package system

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalPreCommitLockParser(t *testing.T) {
	identity := apkTransitionIdentity{Device: unix.Mkdev(8, 257), Inode: 12345}
	valid := "9: FLOCK ADVISORY WRITE 54321 08:101:12345 0 EOF\n"
	for name, raw := range map[string]string{
		"exclusive":      valid,
		"with-unrelated": "7: POSIX ADVISORY READ 123 00:36:40 0 7\n" + valid,
		"blocked-other":  valid + "9: -> FLOCK ADVISORY WRITE 76543 08:101:12345 0 EOF\n",
	} {
		t.Run(name, func(t *testing.T) {
			if err := attestAPKRemovalNativeFlock([]byte(raw), 54321, identity); err != nil {
				t.Fatal(err)
			}
		})
	}
	for name, raw := range map[string]string{
		"missing": "", "blocked-only": strings.Replace(valid, ": FLOCK", ": -> FLOCK", 1),
		"shared":       strings.Replace(valid, "WRITE", "READ", 1),
		"posix":        strings.Replace(valid, "FLOCK", "POSIX", 1),
		"wrong-owner":  strings.Replace(valid, "54321", "54322", 1),
		"wrong-inode":  strings.Replace(valid, "12345", "12346", 1),
		"wrong-device": strings.Replace(valid, "08:101", "09:101", 1),
		"partial":      strings.Replace(valid, "0 EOF", "1 EOF", 1),
		"finite":       strings.Replace(valid, "EOF", "999", 1),
		"duplicate":    valid + valid,
		"conflict":     valid + strings.Replace(valid, "WRITE", "READ", 1),
		"garbage":      valid + "not a kernel lock\n", "nul": valid + "\x00",
		"bad-id":      strings.Replace(valid, "9:", "x:", 1),
		"extra-field": strings.TrimSpace(valid) + " extra\n",
		"oversized":   strings.Repeat("\n", 1<<20+1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := attestAPKRemovalNativeFlock([]byte(raw), 54321, identity); err == nil {
				t.Fatal("invalid lock evidence accepted")
			}
		})
	}
	if attestAPKRemovalNativeFlock([]byte(valid), 1, identity) == nil || attestAPKRemovalNativeFlock([]byte(valid), 54321, apkTransitionIdentity{}) == nil {
		t.Fatal("missing expected lock authority accepted")
	}
}

func TestAPKRemovalPreCommitNativeHelper(t *testing.T) {
	host := os.Getenv("SYSWARDEN_TEST_APK_PRECOMMIT_HOST")
	if host == "" {
		return
	}
	lock, err := openAPKDatabaseLock(t.Context(), host, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(os.Stdout, "native-lock-held"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
}

type apkPreCommitTestFixture struct {
	host               string
	file               *os.File
	digest             string
	binding            apkRemovalSnapshotBinding
	supervisor, native apkNativeProcess
	lock               *apkDatabaseLockProposal
	world, database    []byte
}

func apkPreCommitFixture(t *testing.T, selected string) *apkPreCommitTestFixture {
	t.Helper()
	f := &apkPreCommitTestFixture{host: t.TempDir()}
	f.binding, f.world, f.database = apkRemovalSnapshotTestBinding(selected)
	for _, name := range []string{"etc/apk", "lib/apk/db"} {
		if err := os.MkdirAll(filepath.Join(f.host, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, raw := range map[string][]byte{"etc/apk/world": f.world, "lib/apk/db/installed": f.database, "lib/apk/db/lock": {}} {
		if err := os.WriteFile(filepath.Join(f.host, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	f.supervisor, err = observeAPKNativeProcess(t.Context(), os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	f.binding.PID, f.binding.StartTicks = f.supervisor.PID, f.supervisor.Start
	f.binding.CLISHA256 = f.supervisor.Executable.SHA256
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	f.binding.BootID = strings.TrimSpace(string(boot))
	f.file, f.digest, err = sealAPKRemovalOriginalSnapshot(f.binding, f.world, f.database)
	if err != nil {
		t.Fatal(err)
	}
	originalFile := f.file
	t.Cleanup(func() { _ = originalFile.Close() })
	f.lock, err = captureAPKDatabaseLock(t.Context(), f.host)
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	command := exec.CommandContext(ctx, self, "-test.run=^TestAPKRemovalPreCommitNativeHelper$") // #nosec G204 -- This exact test executable and a fixed inert lock-holder helper.
	command.Env = append(os.Environ(), "SYSWARDEN_TEST_APK_PRECOMMIT_HOST="+f.host)
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var diagnostic bytes.Buffer
	command.Stderr = &diagnostic
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = input.Close()
		if err := command.Wait(); err != nil {
			t.Errorf("private lock holder did not close: %v: %s", err, diagnostic.String())
		}
	})
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || line != "native-lock-held\n" {
		t.Fatal("private lock holder not ready", err, line)
	}
	f.native, err = observeAPKNativeProcess(t.Context(), command.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *apkPreCommitTestFixture) observe(ctx context.Context) (apkRemovalPreCommitObservation, error) {
	return observeAPKRemovalPreCommit(ctx, f.host, f.file, f.digest, f.binding, f.supervisor, f.native, f.lock)
}

func TestAPKRemovalPreCommitLiveNativeLockAndOriginal(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			f := apkPreCommitFixture(t, name)
			beforeWorld, beforeDB := bytes.Clone(f.world), bytes.Clone(f.database)
			for i := 0; i < 2; i++ {
				value, err := f.observe(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if value.Native != f.native || value.Supervisor != f.supervisor || value.Lock != f.lock.Lock || value.WorldSHA256 != apkTransitionDigest(f.world) || value.DatabaseSHA256 != apkTransitionDigest(f.database) {
					t.Fatal("observation lost its original binding")
				}
			}
			for name, want := range map[string][]byte{"etc/apk/world": beforeWorld, "lib/apk/db/installed": beforeDB} {
				root, err := os.OpenRoot(f.host)
				if err != nil {
					t.Fatal(err)
				}
				got, err := root.ReadFile(name)
				if closeErr := root.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal("read-only observer changed native state", err)
				}
			}
		})
	}
}

func TestAPKRemovalPreCommitRefusesChangedAuthority(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, *apkPreCommitTestFixture){
		"native-start":     func(_ *testing.T, f *apkPreCommitTestFixture) { f.native.Start++ },
		"native-parent":    func(_ *testing.T, f *apkPreCommitTestFixture) { f.native.ParentPID++ },
		"native-image":     func(_ *testing.T, f *apkPreCommitTestFixture) { f.native.Executable.SHA256 = strings.Repeat("f", 64) },
		"native-pid":       func(_ *testing.T, f *apkPreCommitTestFixture) { f.native.PID = f.supervisor.PID },
		"supervisor-start": func(_ *testing.T, f *apkPreCommitTestFixture) { f.supervisor.Start++ },
		"supervisor-image": func(_ *testing.T, f *apkPreCommitTestFixture) {
			f.supervisor.Executable.SHA256 = strings.Repeat("f", 64)
		},
		"original-boot": func(_ *testing.T, f *apkPreCommitTestFixture) {
			f.binding.BootID = "11234567-89ab-cdef-0123-456789abcdef"
		},
		"sealed-other-boot": func(t *testing.T, f *apkPreCommitTestFixture) {
			f.binding.BootID = "11234567-89ab-cdef-0123-456789abcdef"
			file, digest, err := sealAPKRemovalOriginalSnapshot(f.binding, f.world, f.database)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = file.Close() })
			f.file, f.digest = file, digest
		},
		"original-cli": func(_ *testing.T, f *apkPreCommitTestFixture) { f.binding.CLISHA256 = strings.Repeat("b", 64) },
		"sealed-foreign-cli": func(t *testing.T, f *apkPreCommitTestFixture) {
			f.binding.CLISHA256 = strings.Repeat("b", 64)
			file, digest, err := sealAPKRemovalOriginalSnapshot(f.binding, f.world, f.database)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = file.Close() })
			f.file, f.digest = file, digest
		},
		"original-digest":  func(_ *testing.T, f *apkPreCommitTestFixture) { f.digest = strings.Repeat("f", 64) },
		"original-package": func(_ *testing.T, f *apkPreCommitTestFixture) { f.binding.Selected.PackageName = "unrelated" },
		"original-missing": func(_ *testing.T, f *apkPreCommitTestFixture) { f.file = nil },
		"lock-missing":     func(_ *testing.T, f *apkPreCommitTestFixture) { f.lock = nil },
		"lock-inode":       func(_ *testing.T, f *apkPreCommitTestFixture) { f.lock.Lock.Inode++ },
		"world": func(t *testing.T, f *apkPreCommitTestFixture) {
			if err := os.WriteFile(filepath.Join(f.host, "etc/apk/world"), append(bytes.Clone(f.world), []byte("unrelated\n")...), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"database": func(t *testing.T, f *apkPreCommitTestFixture) {
			if err := os.WriteFile(filepath.Join(f.host, "lib/apk/db/installed"), append(bytes.Clone(f.database), '\n'), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"world-symlink": func(t *testing.T, f *apkPreCommitTestFixture) {
			p := filepath.Join(f.host, "etc/apk/world")
			if err := os.Rename(p, p+".saved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("world.saved", p); err != nil {
				t.Fatal(err)
			}
		},
		"lock-replacement": func(t *testing.T, f *apkPreCommitTestFixture) {
			p := filepath.Join(f.host, "lib/apk/db/lock")
			if err := os.Rename(p, p+".saved"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, nil, 0600); err != nil {
				t.Fatal(err)
			}
		},
		"lock-mode": func(t *testing.T, f *apkPreCommitTestFixture) {
			if err := os.Chmod(filepath.Join(f.host, "lib/apk/db/lock"), 0400); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := apkPreCommitFixture(t, "syswarden-base")
			mutate(t, f)
			if _, err := f.observe(t.Context()); err == nil {
				t.Fatal("changed pre-commit authority accepted")
			}
		})
	}
	t.Run("context", func(t *testing.T) {
		f := apkPreCommitFixture(t, "syswarden-base")
		if _, err := f.observe(nil); err == nil { //nolint:staticcheck // SA1012: The missing caller context must be refused.
			t.Fatal("nil context accepted")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := f.observe(ctx); err == nil {
			t.Fatal("canceled context accepted")
		}
	})
}

// A busy lock is insufficient: an unrelated holder must not be adopted as the
// native package process, even when the original snapshot remains valid.
func TestAPKRemovalPreCommitRefusesDifferentLockOwner(t *testing.T) {
	f := apkPreCommitFixture(t, "syswarden-base")
	f.native.Executable.Identity.Inode++
	if _, err := f.observe(t.Context()); err == nil {
		t.Fatal("busy lock accepted with a different native executable")
	}
	if err := attestAPKRemovalNativeFlock([]byte(fmt.Sprintf("1: FLOCK ADVISORY WRITE %d %02x:%02x:%d 0 EOF\n", os.Getpid(), unix.Major(f.lock.Lock.Device), unix.Minor(f.lock.Lock.Device), f.lock.Lock.Inode)), f.native.PID, f.lock.Lock); err == nil {
		t.Fatal("another holder accepted")
	}
}
