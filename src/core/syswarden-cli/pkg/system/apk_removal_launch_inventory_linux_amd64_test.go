//go:build linux && amd64

package system

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"reflect"
	"testing"
)

func removalInventoryFixture(t *testing.T, selected string) (packageTarget, []apkTransitionFixtureMember) {
	t.Helper()
	filename, err := packageFilenameForName("v5.00.0", packageFormatAPK, "amd64", selected)
	if err != nil {
		t.Fatal(err)
	}
	target := packageTarget{packageName: selected, os: "linux", architecture: "amd64", format: packageFormatAPK, filename: filename, installer: "/sbin/apk"}
	controls := apkTransitionFixtureControls()
	for i := range controls {
		if controls[i].header.Name == ".PKGINFO" {
			controls[i].content = bytes.ReplaceAll(controls[i].content, []byte("pkgname = syswarden\n"), []byte("pkgname = "+selected+"\n"))
			controls[i].header.Size = int64(len(controls[i].content))
		}
	}
	return target, controls
}

func TestAPKRemovalSinglePassMatchesCompleteIndependentParses(t *testing.T) {
	for _, selected := range []string{compatibilityNativePackageName, baseNativePackageName} {
		t.Run(selected, func(t *testing.T) {
			target, controls := removalInventoryFixture(t, selected)
			raw := apkTransitionFixtureArchiveWithControls(t, apkTransitionFixtureMembers(), controls, true)
			file := openQualificationPayloadFixture(t, "candidate.apk", raw)
			if _, err := file.Seek(3, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			if err := attestNativePackageHeader(t.Context(), target, "v5.00.0", file); err != nil {
				t.Fatal(err)
			}
			want, _, err := readAPKTransitionInventory(t.Context(), file)
			if err != nil {
				t.Fatal(err)
			}
			got, err := readAPKRemovalAttestedInventory(t.Context(), target, "v5.00.0", file)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("single pass differs from complete independently validated inventory", err)
			}
			if offset, err := file.Seek(0, io.SeekCurrent); err != nil || offset != 3 {
				t.Fatal("original descriptor offset changed", err)
			}
		})
	}
}

func TestAPKRemovalSinglePassRejectsSelectionAndHostileInventory(t *testing.T) {
	for _, kind := range []string{"target-os", "target-arch", "target-name", "target-format", "filename", "version", "header-name", "header-arch", "header-revision", "member-mode", "member-link", "extra-member", "duplicate-member", "missing-control", "truncated", "extra-stream", "canceled", "closed"} {
		t.Run(kind, func(t *testing.T) {
			target, controls := removalInventoryFixture(t, compatibilityNativePackageName)
			members := apkTransitionFixtureMembers()
			version := "v5.00.0"
			switch kind {
			case "target-os":
				target.os = "other"
			case "target-arch":
				target.architecture = "unsupported"
			case "target-name":
				target.packageName = "other"
			case "target-format":
				target.format = packageFormatDEB
			case "filename":
				target.filename = "other.apk"
			case "version":
				version = "v5.00.1"
				filename, err := packageFilenameForName(version, packageFormatAPK, "amd64", target.packageName)
				if err != nil {
					t.Fatal(err)
				}
				target.filename = filename
			case "header-name", "header-arch", "header-revision":
				old, new := []byte("pkgname = syswarden\n"), []byte("pkgname = other\n")
				if kind == "header-arch" {
					old, new = []byte("arch = x86_64\n"), []byte("arch = unsupported\n")
				}
				if kind == "header-revision" {
					old, new = []byte("pkgver = 5.00.0-r0\n"), []byte("pkgver = 5.00.0-r1\n")
				}
				changed := false
				for i := range controls {
					if controls[i].header.Name == ".PKGINFO" {
						if !bytes.Contains(controls[i].content, old) {
							t.Fatal("fixture lacks exact hostile header field")
						}
						controls[i].content = bytes.ReplaceAll(controls[i].content, old, new)
						controls[i].header.Size = int64(len(controls[i].content))
						changed = true
					}
				}
				if !changed {
					t.Fatal("missing metadata fixture")
				}
			case "member-mode", "member-link":
				for i := range members {
					if members[i].header.Name == qualificationPackageCLIPath {
						if kind == "member-mode" {
							members[i].header.Mode = 0777
						} else {
							members[i].header.Typeflag = tar.TypeSymlink
							members[i].header.Linkname = "other"
							members[i].header.Size = 0
							members[i].content = nil
						}
					}
				}
			case "extra-member":
				members = append(members, apkTransitionFixtureMember{header: tar.Header{Name: "unexpected", Typeflag: tar.TypeReg, Mode: 0644, Size: 1}, content: []byte("x")})
			case "duplicate-member":
				members = append(members, members[0])
			case "missing-control":
				controls = controls[:len(controls)-1]
			}
			raw := apkTransitionFixtureArchiveWithControls(t, members, controls, true)
			if kind == "truncated" {
				raw = raw[:len(raw)-3]
			}
			if kind == "extra-stream" {
				raw = append(raw, nativeHeaderTestGzip(t, []byte("unexpected"))...)
			}
			file := openQualificationPayloadFixture(t, "candidate.apk", raw)
			ctx := t.Context()
			if kind == "canceled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if kind == "closed" {
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
			}
			inventory, err := readAPKRemovalAttestedInventory(ctx, target, version, file)
			if err == nil || inventory != nil {
				t.Fatal("hostile selection or inventory returned accepted parsed data", kind, err)
			}
		})
	}
}

func TestAPKRemovalSinglePassRereadsChangedOriginalDescriptor(t *testing.T) {
	target, controls := removalInventoryFixture(t, compatibilityNativePackageName)
	raw := apkTransitionFixtureArchiveWithControls(t, apkTransitionFixtureMembers(), controls, true)
	file := openQualificationPayloadFixture(t, "candidate.apk", raw)
	if _, err := readAPKRemovalAttestedInventory(t.Context(), target, "v5.00.0", file); err != nil {
		t.Fatal(err)
	}
	before, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	changed := apkTransitionFixtureMembers()
	changed = append(changed, apkTransitionFixtureMember{header: tar.Header{Name: "foreign", Typeflag: tar.TypeReg, Mode: 0644, Size: 1}, content: []byte("x")})
	replacement := apkTransitionFixtureArchiveWithControls(t, changed, controls, true)
	if err := os.WriteFile(file.Name(), replacement, 0600); err != nil {
		t.Fatal(err)
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("fixture replaced rather than changed the original descriptor", err)
	}
	inventory, err := readAPKRemovalAttestedInventory(t.Context(), target, "v5.00.0", file)
	if err == nil || inventory != nil {
		t.Fatal("changed original archive reused an earlier parsed inventory", err)
	}
}
