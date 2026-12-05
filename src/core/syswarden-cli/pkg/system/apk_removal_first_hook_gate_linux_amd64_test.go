//go:build linux && amd64

package system

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The fixture's keeper passes its original executable as supervisor FD3. The
// supervisor gets a private mount namespace so the real kernel can execute the
// canonical gate spelling without creating a gate in the host configuration.
func apkFirstHookTraceTestMountNamespace(t *testing.T, command *exec.Cmd) {
	t.Helper()
	source, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := source.Close(); err != nil {
			t.Error(err)
		}
	})
	command.ExtraFiles = []*os.File{source}
	command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
}

func apkFirstHookTraceTestPublishGate(t *testing.T) apkTransitionHostEntry {
	t.Helper()
	parent, err := os.Stat("/proc/" + strconv.Itoa(os.Getppid()) + "/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Stat("/proc/self/ns/mnt")
	if err != nil || os.SameFile(parent, self) {
		t.Fatal("test hook requires its own mount namespace", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	etc := t.TempDir()
	if err := mkdirAllSystemTestAt(etc, filepath.Join("apk", "commit_hooks.d"), 0755); err != nil {
		t.Fatal(err)
	}
	gate, err := apkRemovalFirstHookGateBytes(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSystemTestFileAt(etc, filepath.Join("apk", "commit_hooks.d", apkRemovalGateName), gate, 0755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(etc, "/etc", "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount("/etc", 0); err != nil {
			t.Error(err)
		}
	})
	root, err := os.OpenRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	original, err := readAPKNativeHook(root, apkRemovalFirstHookGateArgument)
	if err != nil {
		t.Fatal(err)
	}
	return original
}

func TestAPKRemovalFirstHookRelativeGateUsesOriginalInodeAndBytes(t *testing.T) {
	host := t.TempDir()
	dir := filepath.Join(host, apkTransitionGateDirectory)
	if err := mkdirAllSystemTestAt(host, apkTransitionGateDirectory, 0755); err != nil {
		t.Fatal(err)
	}
	content, err := apkRemovalFirstHookGateBytes(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, apkRemovalGateName)
	if err := writeSystemTestFileAt(dir, apkRemovalGateName, content, 0755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenInRoot(host, ".")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	gate := apkTransitionHostEntry{Path: apkRemovalFirstHookGateArgument, Identity: apkRemovalHostIdentity(info), Content: content}
	if err := checkAPKRemovalRelativeGateFile(root, gate); err != nil {
		t.Fatal("original gate refused", err)
	}
	modified := gate
	modified.Content = append([]byte(nil), content...)
	modified.Content[0] = 'x'
	if err := checkAPKRemovalRelativeGateFile(root, modified); err == nil {
		t.Fatal("unbound script bytes admitted")
	}
	// The symlink still resolves to the identical object through an
	// ordinary path lookup. The actual helper must require a literal walk.
	if err := os.Rename(dir, dir+"-other"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(dir)+"-other", dir); err != nil {
		t.Fatal(err)
	}
	if err := checkAPKRemovalRelativeGateFile(root, gate); err == nil {
		t.Fatal("symlinked parent to original gate admitted")
	}
}
