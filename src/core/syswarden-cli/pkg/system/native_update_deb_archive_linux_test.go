//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeUpdateDebArchiveSourceScope(t *testing.T) {
	for _, contract := range []string{nativeUpdateProtocol, nativeUpdateDEBPostInvokeSource} {
		plan := nativeUpdatePairFixture()
		plan.SourceContract = contract
		h := nativeUpdateHandoff{plan: plan}
		held, err := h.holdHistoricalDEBArchive(t.Context(), nil)
		if err != nil || held != nil || h.debArchiveOperand != "" {
			t.Fatalf("changed a cooperative source's pathname contract %q: %v", contract, err)
		}
	}
	if err := verifyNativeUpdateDEBArguments(os.Getpid(), "/proc/self/fd/3"); err == nil {
		t.Fatal("an unrelated process satisfied the native update argument check")
	}
}

func TestNativeUpdateDebArchiveSealedReader(t *testing.T) {
	const builder = "/usr/bin/dpkg-deb"
	if _, err := os.Stat(builder); errors.Is(err, os.ErrNotExist) {
		t.Skip("Debian package tools are unavailable")
	}
	bundle, err := os.MkdirTemp(t.TempDir(), "bundle-")
	if err != nil {
		t.Fatal(err)
	}
	build := t.TempDir()
	control := filepath.Join(build, "DEBIAN")
	if err := os.Mkdir(control, 0755); err != nil { // #nosec G301 -- dpkg-deb requires a searchable control directory in this private fixture.
		t.Fatal(err)
	}
	if err := os.Chmod(control, 0755); err != nil { // #nosec G302 -- dpkg-deb requires this mode for its private control directory.
		t.Fatal(err)
	}
	const fields = "Package: syswarden\nVersion: 5.00.1\nArchitecture: amd64\nMaintainer: Example <test@example.invalid>\nDescription: inert archive reader fixture\n"
	if err := os.WriteFile(filepath.Join(control, "control"), []byte(fields), 0600); err != nil {
		t.Fatal(err)
	}
	const name = "syswarden_5.00.1_amd64.deb"
	path := filepath.Join(bundle, name)
	cmd := exec.CommandContext(t.Context(), builder, "--build", "--root-owner-group", build, path) // #nosec G204 -- private fixture paths and fixed native builder.
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build inert archive: %v: %s", err, out)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- known archive in the private fixture.
	if err != nil {
		t.Fatal(err)
	}
	plan := nativeUpdatePairFixture()
	plan.PackageName = "syswarden"
	plan.Source.Version = "v4.10.4"
	plan.SourceContract = "historical-4.10.4-deb-noop-upgrade-v1"
	plan.Source.Artifact.SHA256 = "228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf"
	plan.Candidate.Artifact = updateArtifact{Filename: name, Size: int64(len(raw)), SHA256: apkTransitionDigest(raw)}
	t.Run("fresh bundle", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("fresh package custody requires a root-owned bundle")
		}
		snapshot, err := debInstallSnapshot(t.Context(), bundle, debInstallArchive{Artifact: plan.Candidate.Artifact})
		if err != nil {
			t.Fatal(err)
		}
		defer snapshot.Close()
		if err := verifyDEBInstallSnapshot(t.Context(), snapshot, plan.Candidate.Artifact); err != nil {
			t.Fatal(err)
		}
	})
	original, err := os.Open(path) // #nosec G304 -- known archive in the private fixture.
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	if _, err := original.Seek(5, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	wrong := plan.Candidate.Artifact
	wrong.SHA256 = strings.Repeat("0", 64)
	if bad, err := sealNativeDEBArchive(t.Context(), original, wrong); bad != nil || err == nil {
		t.Fatalf("sealed archive survived a signed digest mismatch: %v", err)
	}
	h := nativeUpdateHandoff{plan: plan}
	held, err := h.holdHistoricalDEBArchive(t.Context(), original)
	if err != nil || held == nil {
		t.Fatalf("no sealed archive: %v", err)
	}
	defer held.Close()
	if offset, err := original.Seek(0, io.SeekCurrent); err != nil || offset != 5 {
		t.Fatalf("original descriptor offset changed: %d, %v", offset, err)
	}
	if err := verifyDEBInstallSnapshot(t.Context(), held, plan.Candidate.Artifact); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replaced fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	query := func(ctx context.Context, command string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, command, args...).Output() // #nosec G204 -- native reader selected by the check under test.
	}
	out, err := query(t.Context(), builder, "--field", h.debArchiveOperand, "Package")
	if err != nil || string(out) != "syswarden\n" {
		t.Fatalf("reader lost the original package: %v, %q", err, out)
	}
	_, err = nativeAdmissionClassifyArchiveWith(t.Context(), apkNativeProcess{PID: os.Getpid()}, h.debArchiveOperand, query)
	if err == nil || !strings.Contains(err.Error(), "exact absolute regular pathname") {
		t.Fatalf("cooperative source did not refuse the descriptor alias: %v", err)
	}
}
