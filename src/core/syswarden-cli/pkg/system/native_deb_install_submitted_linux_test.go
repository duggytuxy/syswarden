//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func TestVerifiedDebianSubmissionInterruptedBeforeDispatch(t *testing.T) {
	const name = "syswarden-base"
	const version = "5.00.1"
	for _, program := range []string{"/usr/bin/dpkg", "/usr/bin/dpkg-query", "/usr/bin/dpkg-deb"} {
		if _, err := os.Stat(program); errors.Is(err, os.ErrNotExist) {
			t.Skip("Debian native package utilities are unavailable")
		} else if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	build := filepath.Join(dir, "package")
	control := filepath.Join(build, "DEBIAN")
	if err := os.MkdirAll(control, 0755); err != nil { // #nosec G301 -- dpkg-deb requires a searchable control directory inside the private fixture.
		t.Fatal(err)
	}
	fields := "Package: " + name + "\nVersion: " + version + "\nArchitecture: amd64\nMaintainer: Example <test@example.invalid>\nDescription: inert Debian submission fixture\n"
	if err := os.WriteFile(filepath.Join(control, "control"), []byte(fields), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "test.deb")
	makeArchive := exec.CommandContext(t.Context(), "/usr/bin/dpkg-deb", "--build", "--root-owner-group", build, path) // #nosec G204 -- fixed native builder and paths in a private test directory.
	if raw, err := makeArchive.CombinedOutput(); err != nil {
		t.Fatalf("inert Debian fixture: %v: %s", err, raw)
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the archive was just created inside the private test directory.
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, "dpkg")
	if err := os.Mkdir(db, 0700); err != nil {
		t.Fatal(err)
	}
	status := []byte("Package: independent-package\nStatus: install ok installed\nArchitecture: all\nVersion: 1\nMaintainer: Example <test@example.invalid>\nDescription: independent fixture\n")
	statusPath := filepath.Join(db, "status")
	if err := os.WriteFile(statusPath, status, 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.MemfdCreate("submitted-deb-test", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	original := os.NewFile(uintptr(fd), "submitted Debian fixture")
	// Transfer ownership to the test until the caller deliberately closes it.
	t.Cleanup(func() { _ = original.Close() })
	if _, err := original.Write(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.FcntlInt(original.Fd(), unix.F_ADD_SEALS, debInstallSeals); err != nil {
		t.Fatal(err)
	}
	held, err := duplicateSubmittedDEB(int32(fd)) // #nosec G115 -- memfd_create returns a kernel int descriptor.
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	spec := debInstallArchive{Version: "v" + version, Key: "fixture", Artifact: updateArtifact{PackageName: name, Architecture: "amd64", Size: int64(len(raw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}}
	if _, err := identifySubmittedDEB(t.Context(), held, spec); err != nil {
		t.Fatal(err)
	}
	originalInfo, err := original.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	// The caller's path can now be replaced. The submitted object stays pinned.
	if err := os.WriteFile(path, []byte("different archive"), 0600); err != nil {
		t.Fatal(err)
	}
	intent := debInstallIntent{Coordinator: apkNativeProcess{PID: os.Getpid()}, Descriptor: int(held.Fd())}
	ctx, interrupt := context.WithCancel(t.Context())
	interrupt()
	command := debInstallCommand(ctx, intent)
	wantArgs := []string{"/usr/bin/dpkg", "--install", "/proc/" + strconv.Itoa(os.Getpid()) + "/fd/" + strconv.Itoa(int(held.Fd()))}
	if !slices.Equal(command.Args, wantArgs) {
		t.Fatalf("unexpected native submission %q", command.Args)
	}
	dispatchInfo, err := os.Stat(command.Args[2])
	if err != nil || !os.SameFile(originalInfo, dispatchInfo) {
		t.Fatalf("lost submitted descriptor: %v", err)
	}
	// Read the actual archive through the same operand with the native dpkg
	// frontend. No package hooks run during this control.
	probe := exec.CommandContext(t.Context(), "/usr/bin/dpkg", "--field", command.Args[2], "Package") // #nosec G204 -- read-only dpkg action on the retained test memfd.
	if out, err := probe.Output(); err != nil || string(out) != name+"\n" {
		t.Fatalf("native descriptor read: %v %q", err, out)
	}
	// Cancellation between identification and enrollment must precede every
	// host inspection, receipt write, and package-manager process.
	if err := enrollNativeDEBOrigin(ctx, "", name, spec, nativeUpdateArchive{}, held); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted enrollment: %v", err)
	}
	command.Env = append(command.Env, "DPKG_ADMINDIR="+db, "DPKG_ROOT="+dir)
	if err := command.Run(); !errors.Is(err, context.Canceled) || command.Process != nil {
		t.Fatalf("cancelled native submission obtained a manager: %v", err)
	}
	query := exec.CommandContext(t.Context(), "/usr/bin/dpkg-query", "--admindir="+db, "--show", "--showformat=${binary:Package}\t${db:Status-Status}\n") // #nosec G204 -- read-only native query restricted to a test directory.
	out, err := query.Output()
	if err != nil || string(out) != "independent-package\tinstalled\n" {
		t.Fatalf("unexpected registrations after interruption: %q, %v", out, err)
	}
	after, err := os.ReadFile(statusPath) // #nosec G304 -- the known private database constructed above.
	if err != nil || !bytes.Equal(status, after) {
		t.Fatalf("registration changed: %v", err)
	}
}
