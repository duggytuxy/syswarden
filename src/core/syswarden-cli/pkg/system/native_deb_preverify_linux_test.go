//go:build linux

package system

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSubmittedDEBRequiresTheSignedBytesAndPreservesTheSharedOffset(t *testing.T) {
	const payload = "fixture archive"
	const name = "syswarden-base"
	spec := debInstallArchive{Version: "v5.00.0", Key: "test-key", Artifact: updateArtifact{
		PackageName: name, Architecture: "amd64", Size: int64(len(payload)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(payload))),
	}}
	for _, test := range []struct {
		desc  string
		data  string
		seals int
		valid bool
	}{
		{"exact", payload, debInstallSeals, true},
		{"same length substitution", "fixture archiVe", debInstallSeals, false},
		{"trailing data", payload + " ", debInstallSeals, false},
		{"mutable", payload, 0, false},
		{"future write only", payload, debInstallSeals&^unix.F_SEAL_WRITE | unix.F_SEAL_FUTURE_WRITE, false},
	} {
		t.Run(test.desc, func(t *testing.T) {
			fd, err := unix.MemfdCreate("submitted", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
			if err != nil {
				t.Fatal(err)
			}
			f := os.NewFile(uintptr(fd), "submitted")
			defer f.Close()
			if _, err := f.WriteString(test.data); err != nil {
				t.Fatal(err)
			}
			if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, test.seals); err != nil {
				t.Fatal(err)
			}
			const position = 4
			if _, err := f.Seek(position, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			got, err := identifySubmittedDEB(t.Context(), f, spec)
			want := VerifiedNativeDEB{}
			if test.valid {
				want = VerifiedNativeDEB{Package: name, Version: spec.Version, Architecture: "amd64",
					Size: spec.Artifact.Size, SHA256: spec.Artifact.SHA256, KeyID: spec.Key}
			}
			if (err == nil) != test.valid || got != want {
				t.Fatalf("unexpected verification result %+v, %v", got, err)
			}
			offset, err := f.Seek(0, io.SeekCurrent)
			if err != nil || offset != position {
				t.Fatalf("shared descriptor offset is %d, want %d: %v", offset, position, err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if test.valid {
				got, err = identifySubmittedDEB(ctx, f, spec)
				if !errors.Is(err, context.Canceled) || got != (VerifiedNativeDEB{}) {
					t.Fatalf("cancelled verification returned %+v, %v", got, err)
				}
			}
		})
	}
}

func TestVerifyDEBRejectsMissingAuthority(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "unsigned.deb")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	descriptor := f.Fd()
	if descriptor > math.MaxInt32 {
		t.Error("fixture descriptor exceeds the supported range")
		return
	}
	for _, fd := range []int32{-1, 0, 1, 2, int32(descriptor)} {
		got, err := VerifyNativeDEBForInstall(t.Context(), t.TempDir(), "v5.00.0", "syswarden", fd)
		if err == nil || got != (VerifiedNativeDEB{}) {
			t.Fatalf("missing signed authority returned %+v, %v", got, err)
		}
	}
	if _, err := f.Stat(); err != nil {
		t.Fatalf("verification consumed the caller's descriptor: %v", err)
	}
}

func TestOpenedDEBRequiresTheSameSealedObject(t *testing.T) {
	const payload = "identical archive bytes"
	newSealed := func() *os.File {
		t.Helper()
		fd, err := unix.MemfdCreate("archive", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		if err != nil {
			t.Fatal(err)
		}
		f := os.NewFile(uintptr(fd), "archive")
		t.Cleanup(func() { _ = f.Close() })
		if _, err := f.WriteString(payload); err != nil {
			t.Fatal(err)
		}
		if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, debInstallSeals); err != nil {
			t.Fatal(err)
		}
		return f
	}
	original := newSealed()
	second := newSealed()
	for _, tc := range []struct {
		name  string
		file  *os.File
		flags int
		valid bool
	}{
		{"same object", original, unix.O_RDONLY, true},
		{"same bytes in another sealed object", second, unix.O_RDONLY, false},
		{"path descriptor", original, unix.O_PATH, false},
		{"read write descriptor", original, unix.O_RDWR, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opened, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", tc.file.Fd()), tc.flags, 0) // #nosec G304 -- reopen the test's own pinned kernel object.
			if err != nil {
				t.Fatal(err)
			}
			defer opened.Close()
			if got := matchOpenedDEB(original, opened); (got == nil) != tc.valid {
				t.Fatalf("descriptor comparison returned %v", got)
			}
			if tc.valid {
				bounds := updateArtifact{Size: int64(len(payload)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))}
				if err := verifyDEBInstallSnapshot(t.Context(), original, bounds); err != nil {
					t.Fatal(err)
				}
				pos, err := opened.Seek(0, io.SeekCurrent)
				if err != nil || pos != 0 {
					t.Fatalf("reader offset changed: %d, %v", pos, err)
				}
			}
		})
	}
}
