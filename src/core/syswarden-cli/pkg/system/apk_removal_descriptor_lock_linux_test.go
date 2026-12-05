//go:build linux

package system

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func TestAPKRemovalDescriptorFlockParser(t *testing.T) {
	valid := "pos:\t0\nflags:\t02100002\nmnt_id:\t61\nino:\t12345\nlock:\t1: FLOCK ADVISORY WRITE 54321 00:25:12345 0 EOF\n"
	got, err := parseAPKRemovalDescriptorFlock([]byte(valid), 54321, 12345, 61)
	if err != nil || got != "00:25" {
		t.Fatal("exact descriptor-local proof refused", got, err)
	}
	// The caller separately binds the actual descriptor and mount. No stat
	// device is inferred from the kernel's superblock display string here.
	for name, raw := range map[string]string{
		"empty": "", "missing-newline": strings.TrimSuffix(valid, "\n"), "nul": valid + "\x00", "cr": strings.Replace(valid, "\n", "\r\n", 1),
		"wrong-mount": strings.Replace(valid, "mnt_id:\t61", "mnt_id:\t62", 1),
		"wrong-inode": strings.ReplaceAll(valid, "12345", "12346"),
		"wrong-owner": strings.Replace(valid, "54321", "54322", 1),
		"shared":      strings.Replace(valid, "WRITE", "READ", 1), "posix": strings.Replace(valid, "FLOCK", "POSIX", 1),
		"blocked": strings.Replace(valid, "1: FLOCK", "1: -> FLOCK", 1), "finite": strings.Replace(valid, "0 EOF", "0 9", 1),
		"partial": strings.Replace(valid, "0 EOF", "1 EOF", 1), "duplicate": valid + "lock: 2: FLOCK ADVISORY WRITE 54321 00:25:12345 0 EOF\n",
		"unknown-field": valid + "unknown: 1\n", "duplicate-mount": valid + "mnt_id: 61\n",
		"readonly": strings.Replace(valid, "02100002", "02100000", 1), "path-only": strings.Replace(valid, "02100002", "012100002", 1),
		"inheritable": strings.Replace(valid, "02100002", "0100002", 1), "wrong-position": strings.Replace(valid, "pos:\t0", "pos:\t1", 1),
		"noncanonical-device": strings.Replace(valid, "00:25", "000:25", 1), "bad-device": strings.Replace(valid, "00:25", "gg:25", 1),
		"zero-ordinal": strings.Replace(valid, "1: FLOCK", "0: FLOCK", 1), "bad-ordinal": strings.Replace(valid, "1: FLOCK", "01: FLOCK", 1),
		"oversized": strings.Repeat("x", 4097),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseAPKRemovalDescriptorFlock([]byte(raw), 54321, 12345, 61); err == nil {
				t.Fatal("altered descriptor lock accepted")
			}
		})
	}
	if _, err := parseAPKRemovalDescriptorFlock([]byte(valid), 1, 12345, 61); err == nil {
		t.Fatal("unbound process accepted")
	}
	if _, err := parseAPKRemovalDescriptorFlock([]byte(valid), 54321, 0, 61); err == nil {
		t.Fatal("unbound inode accepted")
	}
	if _, err := parseAPKRemovalDescriptorFlock([]byte(valid), 54321, 12345, 0); err == nil {
		t.Fatal("unbound mount accepted")
	}
}

func TestAPKRemovalDescriptorFlockLive(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			f := apkPreCommitFixture(t, name)
			for i := 0; i < 2; i++ {
				v, err := observeAPKRemovalDescriptorFlock(t.Context(), f.host, f.native, f.lock)
				if err != nil {
					t.Fatal(err)
				}
				n, err := strconv.ParseUint(v.Descriptor, 10, 31)
				if err != nil || strconv.FormatUint(n, 10) != v.Descriptor || v.Native != f.native || v.Lock != f.lock.Lock || v.MountID == 0 || v.KernelDevice == "" || !validSHA256(v.InfoSHA256) {
					t.Fatal("descriptor binding incomplete", fmt.Sprint(v))
				}
			}
		})
	}
}

func TestAPKRemovalDescriptorFlockRefusesForeignAuthority(t *testing.T) {
	for _, name := range []string{"native-start", "native-image", "caller-instead-of-native", "lock-inode", "lock-device", "missing-lock", "nil-context", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			f := apkPreCommitFixture(t, "syswarden-base")
			native := f.native
			lock := f.lock
			ctx := t.Context()
			switch name {
			case "native-start":
				native.Start++
			case "native-image":
				native.Executable.SHA256 = strings.Repeat("a", 64)
			case "caller-instead-of-native":
				native = f.supervisor
			case "lock-inode":
				lock.Lock.Inode++
			case "lock-device":
				lock.Lock.Device++
			case "missing-lock":
				lock = nil
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err := observeAPKRemovalDescriptorFlock(ctx, f.host, native, lock); err == nil {
				t.Fatal("foreign descriptor authority accepted")
			}
		})
	}
}
