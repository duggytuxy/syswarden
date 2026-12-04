//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Run the production root-ownership requirement under a mapped UID/GID where
// available. A namespace setup refusal remains an explicit test limitation.
func apkRemovalRepositoryTestRoot(t *testing.T) bool {
	t.Helper()
	if os.Geteuid() == 0 && os.Getegid() == 0 {
		return true
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), self, "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.v") // #nosec G204 -- Reexecutes the current test binary and the exact selected test.
	command.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Geteuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getegid(), Size: 1}},
	}
	output, err := command.CombinedOutput()
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		t.Skipf("root-owned repository test requires an available mapped user namespace: %v", err)
	}
	if err != nil {
		t.Fatalf("mapped root repository test failed: %v\n%s", err, output)
	}
	t.Logf("mapped root repository test: %s", output)
	return false
}

// Two fixtures need namespace capabilities for a private mount and a protected
// journal append. Hosted Ubuntu supplies these in Podman's rootless namespace.
func apkRemovalCapabilityTestRoot(t *testing.T) bool {
	t.Helper()
	if os.Getenv("SYSWARDEN_TEST_APK_PODMAN_USERNS") != "1" {
		return apkRemovalRepositoryTestRoot(t)
	}
	if os.Getenv("SYSWARDEN_TEST_APK_PODMAN_CHILD") == "1" {
		if os.Geteuid() != 0 || os.Getegid() != 0 {
			t.Fatal("APK capability fixture requires namespace root")
		}
		for _, name := range []string{"/proc/self/uid_map", "/proc/self/gid_map"} {
			raw, err := os.ReadFile(name) // #nosec G304 -- Closed pair of kernel namespace mapping paths.
			if err != nil || !apkOracleRemappedRoot(raw) {
				t.Fatal("APK capability fixture requires remapped root credentials", name, err)
			}
		}
		return true
	}
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		t.Fatal("APK rootless fixture must be launched by an unprivileged user")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "/usr/bin/podman", "--remote=false", "unshare", self, "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.v") // #nosec G204 -- The local rootless launcher reexecutes only the current binary and the exact selected test.
	command.Env = append(os.Environ(), "SYSWARDEN_TEST_APK_PODMAN_CHILD=1")
	output, err := command.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("--- PASS: "+t.Name()+" (")) {
		t.Fatalf("rootless APK capability fixture failed: %v\n%s", err, output)
	}
	t.Logf("rootless APK capability fixture: %s", output)
	return false
}

func TestAPKRemovalRepositoryBindingRequiresExactEmptyProfile(t *testing.T) {
	original := apkRemovalRepositoryBinding{Descriptor: 8, Seals: apkRemovalRepositorySeals, SHA256: apkTransitionDigest(nil),
		Identity: apkTransitionIdentity{Device: 1, Inode: 1, Mode: unix.S_IFREG | 0400}}
	if !original.valid() {
		t.Fatal("exact empty repository profile rejected")
	}
	for name, change := range map[string]func(*apkRemovalRepositoryBinding){
		"slot":          func(b *apkRemovalRepositoryBinding) { b.Descriptor++ },
		"digest":        func(b *apkRemovalRepositoryBinding) { b.SHA256 = apkTransitionDigest([]byte{0}) },
		"future-write":  func(b *apkRemovalRepositoryBinding) { b.Seals = b.Seals&^unix.F_SEAL_WRITE | unix.F_SEAL_FUTURE_WRITE },
		"extra-seal":    func(b *apkRemovalRepositoryBinding) { b.Seals |= unix.F_SEAL_FUTURE_WRITE },
		"device":        func(b *apkRemovalRepositoryBinding) { b.Identity.Device = 0 },
		"inode":         func(b *apkRemovalRepositoryBinding) { b.Identity.Inode = 0 },
		"size":          func(b *apkRemovalRepositoryBinding) { b.Identity.Size++ },
		"linked":        func(b *apkRemovalRepositoryBinding) { b.Identity.Links++ },
		"writable-mode": func(b *apkRemovalRepositoryBinding) { b.Identity.Mode |= 0200 },
		"uid":           func(b *apkRemovalRepositoryBinding) { b.Identity.UID++ },
		"gid":           func(b *apkRemovalRepositoryBinding) { b.Identity.GID++ },
		"mtime":         func(b *apkRemovalRepositoryBinding) { b.Identity.ModifiedNS = 1e9 },
		"ctime":         func(b *apkRemovalRepositoryBinding) { b.Identity.ChangedNS = -1 },
	} {
		b := original
		change(&b)
		if b.valid() {
			t.Error("altered repository binding accepted", name)
		}
	}
}

func TestAPKRemovalEmptyRepositoriesOriginalCustody(t *testing.T) {
	if !apkRemovalRepositoryTestRoot(t) {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	parent, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	r, err := newAPKRemovalEmptyRepositories(ctx, parent)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := r.CloseAfterReaping(ctx); err != nil {
			t.Error(err)
		}
	}()
	if err := r.check(ctx, parent); err != nil {
		t.Fatal(err)
	}
	copied := *r
	if copied.check(ctx, parent) == nil || copied.CloseAfterReaping(ctx) == nil {
		t.Fatal("copied owner controlled original custody")
	}
	otherParent := parent
	otherParent.Start++
	if r.check(ctx, otherParent) == nil {
		t.Fatal("changed original supervisor admitted")
	}
	other, err := newAPKRemovalEmptyRepositories(ctx, parent)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := other.CloseAfterReaping(ctx); err != nil {
			t.Error(err)
		}
	}()
	if err := attestAPKRemovalRepositoryDescriptor(other.read.Fd(), r.binding, unix.FD_CLOEXEC); err == nil {
		t.Fatal("separately sealed empty object admitted")
	}
	if duplicate, err := openAPKRemovalEmptyRepositoryRead(r.read, other.binding); err == nil || duplicate != nil {
		t.Fatal("partial acquisition returned a replacement reference", err)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err == nil && apkTransitionStat(&st) == r.binding.Identity {
			count++
		}
	}
	if count != 1 || r.check(ctx, parent) != nil || other.check(ctx, parent) != nil {
		t.Fatal("partial acquisition failed to preserve only the original references", count)
	}
	drifted := r.binding
	drifted.Identity.ModifiedSec++
	if err := attestAPKRemovalRepositoryDescriptor(r.read.Fd(), drifted, unix.FD_CLOEXEC); err == nil {
		t.Fatal("changed timestamp accepted")
	}
	if err := attestAPKRemovalRepositoryDescriptor(r.read.Fd(), r.binding, 0); err == nil {
		t.Fatal("wrong descriptor flags admitted")
	}
	if _, err := unix.FcntlInt(r.read.Fd(), unix.F_SETFL, unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	if err := r.check(ctx, parent); err == nil {
		t.Fatal("extra read flags admitted")
	}
	if _, err := unix.FcntlInt(r.read.Fd(), unix.F_SETFL, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := r.read.Write([]byte{1}); !errors.Is(err, unix.EBADF) {
		t.Fatal("original read-only descriptor accepted a write", err)
	}
	done := make(chan struct{})
	r.family = &apkRemovalFamilyController{done: done}
	if err := r.CloseAfterReaping(ctx); err == nil {
		t.Fatal("unreaped family released its original repository")
	}
	close(done)
	if err := r.CloseAfterReaping(ctx); err == nil {
		t.Fatal("incomplete cleanup released its original repository")
	}
	r.family.final.Record.Root = parent.PID + 1
	r.family.final.Record.CleanupComplete = true
	if err := r.CloseAfterReaping(ctx); err == nil {
		t.Fatal("family without original group reaping released its repository")
	}
	r.family.final.Record.OriginalGroupsReaped = true
	if err := r.CloseAfterReaping(ctx); err == nil {
		t.Fatal("family without exhausted waits released its repository")
	}
	r.family.final.Record.WaitChildrenExhausted = true
	if err := r.CloseAfterReaping(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.read.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatal("completed family retained its original repository", err)
	}
	if err := other.check(ctx, parent); err != nil {
		t.Fatal("closing original owner affected a separate object", err)
	}
}

func TestAPKRemovalEmptyRepositoryRefusesPhysicalAlternatives(t *testing.T) {
	if !apkRemovalRepositoryTestRoot(t) {
		return
	}
	for _, name := range []string{"writable-reference", "future-write-only", "wrong-mode", "wrong-size"} {
		t.Run(name, func(t *testing.T) {
			fd, err := unix.MemfdCreate("apk-repository-test-alternative", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
			if err != nil {
				t.Fatal(err)
			}
			file := os.NewFile(uintptr(fd), "original-repository-alternative")
			defer file.Close()
			mode := os.FileMode(0400)
			if name == "wrong-mode" {
				mode = 0600
			}
			if err := file.Chmod(mode); err != nil {
				t.Fatal(err)
			}
			if name == "wrong-size" {
				if _, err := file.Write([]byte{0}); err != nil {
					t.Fatal(err)
				}
			}
			seals := apkRemovalRepositorySeals
			if name == "future-write-only" {
				seals = seals&^unix.F_SEAL_WRITE | unix.F_SEAL_FUTURE_WRITE
			}
			if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, seals); err != nil {
				t.Fatal(err)
			}
			info, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			binding := apkRemovalRepositoryBinding{Descriptor: 8, Identity: apkTransitionStat(info.Sys().(*syscall.Stat_t)), SHA256: apkTransitionDigest(nil), Seals: apkRemovalRepositorySeals}
			binding.Identity.Mode, binding.Identity.Size = unix.S_IFREG|0400, 0
			if !binding.valid() {
				t.Fatal("synthetic expected binding is structurally invalid")
			}
			if name == "writable-reference" {
				if err := attestAPKRemovalRepositoryDescriptor(file.Fd(), binding, unix.FD_CLOEXEC); err == nil {
					t.Fatal("writable description admitted")
				}
			} else if read, err := openAPKRemovalEmptyRepositoryRead(file, binding); err == nil || read != nil {
				t.Fatal("physically different repository admitted", err)
			}
		})
	}
}

func TestAPKRemovalEmptyRepositorySealsRejectMappedWritersAndResizing(t *testing.T) {
	fd, err := unix.MemfdCreate("apk-repository-test-map", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, 4096); err != nil {
		t.Fatal(err)
	}
	mapping, err := unix.Mmap(fd, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	_, sealErr := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, apkRemovalRepositorySeals)
	if err := unix.Munmap(mapping); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(sealErr, unix.EBUSY) {
		t.Fatal("shared writer did not block repository seals", sealErr)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, apkRemovalRepositorySeals); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int64{0, 8192} {
		if err := unix.Ftruncate(fd, size); !errors.Is(err, unix.EPERM) {
			t.Error("sealed object resized", size, err)
		}
	}
	if _, err := unix.Pwrite(fd, []byte{1}, 0); !errors.Is(err, unix.EPERM) {
		t.Error("sealed object accepted a write on the original writable description", err)
	}
}

const apkRemovalRepositoryTestImage = "apk-repository-descriptor-test-image"

// The guarded exec resets the environment. Select this fixed test-only image
// by its exact filename and native argv before the test runner parses flags.
func init() {
	if len(os.Args) == 0 || os.Args[0] != "/sbin/apk" {
		return
	}
	self, err := os.Executable()
	if err != nil || filepath.Base(self) != apkRemovalRepositoryTestImage {
		return
	}
	if len(os.Args) != 10 || os.Args[4] != "--repositories-file=/proc/self/fd/8" {
		os.Exit(71)
	}
	for _, fd := range []uintptr{123, 255} {
		if _, err := unix.FcntlInt(fd, unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			os.Exit(72)
		}
	}
	var status syscall.Stat_t
	if err := syscall.Fstat(apkRemovalRepositoryFD, &status); err != nil {
		os.Exit(73)
	}
	binding := apkRemovalRepositoryBinding{Descriptor: 8, Identity: apkTransitionStat(&status), SHA256: apkTransitionDigest(nil), Seals: apkRemovalRepositorySeals}
	if err := attestAPKRemovalRepositoryDescriptor(apkRemovalRepositoryFD, binding, 0); err != nil {
		os.Exit(74)
	}
	data, err := apkExecutionJSON(binding)
	if err != nil {
		os.Exit(75)
	}
	if n, err := os.Stdout.Write(data); err != nil || n != len(data) {
		os.Exit(76)
	}
	os.Exit(0)
}

func TestAPKRemovalGuardedExecPreservesOnlyOriginalRepository(t *testing.T) {
	if !apkRemovalRepositoryTestRoot(t) {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	const inherited = "SYSWARDEN_TEST_APK_REPOSITORY_EXEC_BINDING"
	if packet := os.Getenv(inherited); packet != "" {
		var binding apkRemovalRepositoryBinding
		if err := decodeAPKTransitionJSON([]byte(packet), &binding); err != nil {
			t.Fatal(err)
		}
		parent, err := observeAPKNativeProcess(ctx, os.Getppid())
		if err != nil {
			t.Fatal(err)
		}
		native := os.NewFile(7, "test-guarded-native")
		defer native.Close()
		repositories := os.NewFile(8, "test-inherited-repository")
		defer repositories.Close()
		if err := attestAPKRemovalRepositoryDescriptor(repositories.Fd(), binding, 0); err != nil {
			t.Fatal(err)
		}
		for _, slot := range []int{123, 255} {
			fd, err := unix.FcntlInt(repositories.Fd(), unix.F_DUPFD, slot)
			if err != nil || fd != slot {
				t.Fatal("cannot bind disposable descriptor", slot, fd, err)
			}
			defer unix.Close(fd)
		}
		t.Fatal(execAPKRemovalStoppedChild(ctx, parent, native, apkRemovalChildEvidenceTest(t, native), "syswarden-base", repositories, binding))
	}
	parent, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	r, err := newAPKRemovalEmptyRepositories(ctx, parent)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := r.CloseAfterReaping(ctx); err != nil {
			t.Error(err)
		}
	}()
	packet, err := apkExecutionJSON(r.binding)
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	imageDirectory := t.TempDir()
	image, err := openSystemTestFileAt(imageDirectory, apkRemovalRepositoryTestImage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(image, source)
	if err := errors.Join(err, image.Close()); err != nil {
		t.Fatal(err)
	}
	image, err = os.OpenInRoot(imageDirectory, apkRemovalRepositoryTestImage)
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	command := exec.CommandContext(ctx, self, "-test.run=^"+t.Name()+"$") // #nosec G204 -- Private helper uses the current test image and its fixed inert copy.
	command.Env = append(os.Environ(), inherited+"="+string(packet))
	command.ExtraFiles = []*os.File{nil, nil, nil, nil, image, r.read}
	output, err := command.CombinedOutput()
	if err != nil || !bytes.Equal(output, packet) {
		t.Fatalf("guarded exec did not preserve only its original repository: %v\n%s", err, output)
	}
}

func TestAPKRemovalGuardedPromptRejectsOtherWarningProfiles(t *testing.T) {
	for _, warnings := range [][]string{nil, {"WARNING: unexpected repository"}} {
		// This partial owner has enough custody to reach the guarded warning
		// check. Its snapshot is borrowed and is never read or closed.
		c := &apkRemovalConfirmationInput{family: &apkRemovalFamilyController{}, snapshot: os.Stdin, guardedDiagnostics: &apkRemovalDiagnostics{}}
		c.owner = c
		_, err := c.Observe(t.Context(), warnings)
		if err == nil || err.Error() != "APK guarded prompt requires an explicit empty warning list" || !c.failed {
			t.Fatal("unsupported guarded warning profile did not fail before observing the prompt", err)
		}
	}
}
