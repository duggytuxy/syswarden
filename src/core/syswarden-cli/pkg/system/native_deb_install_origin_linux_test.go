//go:build linux

package system

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDEBRemovalOriginReportsTheMissingEnrollment(t *testing.T) {
	path := filepath.Join(debInstallOrigins, "syswarden-base")
	for _, tc := range []struct {
		name, op, file string
		cause          error
		explain        bool
	}{
		{"missing enrollment root", "lstat", debInstallOrigins, os.ErrNotExist, true},
		{"missing package enrollment", "lstat", path, os.ErrNotExist, true},
		{"missing backup parent", "lstat", filepath.Dir(debInstallOrigins), os.ErrNotExist, false},
		{"missing retained member", "lstat", filepath.Join(path, "closed.json"), os.ErrNotExist, false},
		{"lost while pinning", "open", path, os.ErrNotExist, false},
		{"inaccessible enrollment", "lstat", path, os.ErrPermission, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := errors.Join(errors.New("directory inspection failed"), &os.PathError{Op: tc.op, Path: tc.file, Err: tc.cause})
			got := debRemovalOriginOpenError(path, observed)
			if !errors.Is(got, observed) || !errors.Is(got, tc.cause) ||
				strings.Contains(got.Error(), "original installation receipt for syswarden-base") != tc.explain {
				t.Fatalf("unexpected removal diagnosis: %v", got)
			}
			if !tc.explain && got != observed {
				t.Fatal("an unrelated inspection error was reclassified")
			}
		})
	}
}

func TestDEBInstallOriginRegistrationBoundaries(t *testing.T) {
	const foreign = "unrelated\tinstall ok installed\t3\tamd64\n"
	const name = "syswarden-base"
	const fresh = "syswarden-base\tinstall reinstreq half-installed\t5.00.1\tamd64\n"
	const configure = "syswarden-base\tinstall ok half-configured\t5.00.1\tamd64\n"
	const installed = "syswarden-base\tinstall ok installed\t5.00.1\tamd64\n"
	for _, tc := range []struct {
		stage, rows string
		ok          bool
	}{
		{"fresh", foreign, true}, {"fresh", "", false}, {"fresh", foreign + installed, false},
		{"fresh", foreign + "syswarden\tdeinstall ok config-files\t5.00.0\tamd64\n", false},
		{"preinst", foreign + fresh, true}, {"preinst", foreign + configure, false}, {"preinst", foreign + installed, false},
		{"postinst", foreign + configure, true}, {"postinst", foreign + fresh, false}, {"postinst", foreign + installed, false},
		{"installed", foreign + installed, true}, {"installed", foreign + configure, false}, {"revalidate", foreign + "syswarden-base\tdeinstall ok installed\t5.00.1\tamd64\n", true},
		{"revalidate", foreign + "syswarden-base\tdeinstall ok installed\t5.00.1\ti386\n", false},
		{"installed", foreign + "syswarden-base\tinstall ok installed\t5.00.0\tamd64\n", false},
		{"installed", foreign + installed + "syswarden\tinstall ok installed\t5.00.1\tamd64\n", false},
	} {
		if got := debInstallCheckRows([]byte(tc.rows), name, tc.stage, "5.00.1"); (got == nil) != tc.ok {
			t.Fatalf("%s %q: %v", tc.stage, tc.rows, got)
		}
	}
}
func TestDEBInstallOriginFreshShellArguments(t *testing.T) {
	for _, tc := range []struct {
		phase string
		args  []string
		ok    bool
	}{
		{"preinst", []string{"/bin/sh", "/script", "install"}, true}, {"preinst", []string{"/bin/sh", "/script", "upgrade", "5.00.1"}, false},
		{"preinst", []string{"/bin/sh", "/script", "install", "4.10.4", "5.00.1"}, false}, {"preinst", []string{"/bin/sh", "/other", "install"}, false},
		{"postinst", []string{"/bin/sh", "/script", "configure", ""}, true}, {"postinst", []string{"/bin/sh", "/script", "configure", "5.00.1"}, false},
		{"postinst", []string{"/bin/sh", "/script", "triggered", "marker"}, false},
	} {
		if validDEBInstallPhaseArgs(tc.args, "/script", tc.phase) != tc.ok {
			t.Fatal(tc)
		}
	}
}
func TestDEBInstallOriginArchiveMustBeImmutableAndSigned(t *testing.T) {
	temp, err := unix.MemfdCreate("deb-origin-test", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(temp), "fixture")
	defer f.Close()
	body := []byte("signed native archive fixture")
	if _, err = f.Write(body); err != nil {
		t.Fatal(err)
	}
	a := updateArtifact{Size: int64(len(body)), SHA256: fmt.Sprintf("%x", sha256.Sum256(body))}
	if verifyDEBInstallSnapshot(t.Context(), f, a) == nil {
		t.Fatal("mutable archive accepted")
	}
	if _, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, debInstallSeals); err != nil {
		t.Fatal(err)
	}
	if err = verifyDEBInstallSnapshot(t.Context(), f, a); err != nil {
		t.Fatal(err)
	}
	a.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("different original")))
	if verifyDEBInstallSnapshot(t.Context(), f, a) == nil {
		t.Fatal("unrelated immutable archive accepted")
	}
}

func TestDEBInstallOriginRequiresOriginalPostinstGeneration(t *testing.T) {
	const name = "syswarden-base"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("signed script")))
	f := debFinishFile{Generation: debFinishGeneration{Inode: 501}, Bytes: 13, SHA256: hash}
	a := nativeUpdateArchive{Scripts: []nativeUpdateScript{{Name: "preinst", Size: 13, SHA256: hash}, {Name: "postinst", Size: 13, SHA256: hash}, {Name: "prerm", Size: 13, SHA256: hash}}}
	p := debInstallPhase{Script: f}
	q := debInstallPhase{Script: f, Objects: map[string]debInstallObject{}}
	for _, n := range []string{"preinst", "postinst"} {
		q.Objects["var/lib/dpkg/info/"+name+"."+n] = debInstallObject{Generation: f.Generation, Bytes: f.Bytes, SHA256: f.SHA256}
	}
	if err := debInstallWitnessScripts(a, name, p, q); err != nil {
		t.Fatal(err)
	}
	q.Script.Generation.Inode++
	if err := debInstallWitnessScripts(a, name, p, q); err == nil {
		t.Fatal("same-byte replacement accepted")
	}
}
