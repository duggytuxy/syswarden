//go:build linux

package system

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDEBInstallSharedDirectoryAttributeScope(t *testing.T) {
	for _, tc := range []struct {
		path, kind string
		shared     bool
	}{
		{"opt", "parent", true}, {"usr/local/bin", "parent", true},
		{"opt", "directory", false}, {"usr/local/bin", "file", false},
		{"var/lib/dpkg/info", "parent", false}, {"opt/syswarden/bin", "parent", false},
	} {
		if debInstallSharedAttributeParent(nativeUpdateMember{Path: tc.path, Kind: tc.kind}) != tc.shared {
			t.Fatalf("unexpected shared attribute scope for %s %s", tc.kind, tc.path)
		}
	}
}

func TestDEBInstallSharedDirectoryRefusesUnsafeAttributes(t *testing.T) {
	check := func(label []byte) error {
		if !bytes.Equal(label, []byte("default\x00")) {
			return errors.New("nondefault label")
		}
		return nil
	}
	for _, attr := range []nativeDescriptorAttribute{
		{"security.capability", nil}, {"system.posix_acl_access", nil}, {"system.posix_acl_default", nil},
		{"trusted.owner", nil}, {"security.selinux", []byte("unexpected\x00")}, {"security.selinux", nil},
		{"user.\xff", nil},
	} {
		if _, err := debInstallSharedAttributeDigest([]nativeDescriptorAttribute{attr}, check); err == nil {
			t.Fatalf("unsupported attribute accepted: %q", attr.Name)
		}
	}
	label := []byte("default\x00")
	for _, attrs := range [][]nativeDescriptorAttribute{nil, {{"security.selinux", label}}} {
		want := apkTransitionDigest(nil)
		if len(attrs) != 0 {
			want = apkTransitionDigest(label)
		}
		got, err := debInstallSharedAttributeDigest(attrs, check)
		if err != nil || got != want {
			t.Fatalf("previous shared directory digest changed: %v", err)
		}
	}
}

func TestDEBInstallSharedDirectoryAttributesRequireOriginal(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "shared")
	parent, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if err := parent.Mkdir("shared", 0700); err != nil {
		t.Fatal(err)
	}
	file, err := parent.Open("shared")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fd := int(file.Fd())
	initial, err := readNativeDescriptorAttributes(file)
	if err != nil {
		t.Fatal(err)
	}
	var defaultLabel []byte
	for _, entry := range initial {
		if entry.Name == "security.selinux" {
			defaultLabel = entry.Value
		}
	}
	checkLabel := func(label []byte) error {
		if !bytes.Equal(label, defaultLabel) {
			return errors.New("label differs from the independent fixture")
		}
		return nil
	}
	key := "user.administrator.directory-check"
	value := []byte("site\x00value")
	if err := unix.Fsetxattr(fd, key, value, unix.XATTR_CREATE); err != nil {
		t.Fatal(err)
	}
	observe := func() map[string]debInstallObject {
		t.Helper()
		hash, err := debInstallSharedDirectoryAttributes(t.Context(), file, checkLabel)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]debInstallObject{"opt": {AttributesSHA256: hash}}
	}
	original := observe()
	if err := verifyDEBInstallSharedDirectories(original, observe()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(value))
	n, err := unix.Fgetxattr(fd, key, buf)
	if err != nil || n != len(value) || !bytes.Equal(buf, value) {
		t.Fatalf("original administrator value changed: %v", err)
	}
	if _, err := nativeUpdatePathAttributes(t.Context(), parent, "shared", path); err == nil {
		t.Fatal("ordinary payload policy accepted administrator attributes")
	}
	if err := unix.Fsetxattr(fd, key, []byte("site\x00other"), unix.XATTR_REPLACE); err != nil {
		t.Fatal(err)
	}
	if err := verifyDEBInstallSharedDirectories(original, observe()); err == nil {
		t.Fatal("changed administrator value accepted")
	}
	if len(defaultLabel) != 0 {
		_, err := debInstallSharedDirectoryAttributes(t.Context(), file, func(label []byte) error {
			return unix.Fsetxattr(fd, key, value, unix.XATTR_REPLACE)
		})
		if err == nil {
			t.Fatal("accepted change between the two descriptor observations")
		}
	}
}
