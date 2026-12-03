//go:build linux

package system

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func apkRemovalSnapshotTestBinding(name string) (apkRemovalSnapshotBinding, []byte, []byte) {
	selected, world, database, _, _ := apkRemovalTestState(name)
	return apkRemovalSnapshotBinding{Selected: selected, BootID: "01234567-89ab-cdef-0123-456789abcdef", PID: 123, StartTicks: 456, CLISHA256: strings.Repeat("a", 64)}, world, database
}

func apkRemovalSnapshotTestFile(t *testing.T, raw []byte, mode os.FileMode, seals int) *os.File {
	t.Helper()
	fd, err := unix.MemfdCreate("apk-removal-snapshot-inert-fixture", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "apk-removal-snapshot-inert-fixture")
	if file == nil {
		_ = unix.Close(fd)
		t.Fatal("fixture descriptor unavailable")
	}
	t.Cleanup(func() { _ = file.Close() })
	if _, err := file.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := file.Chmod(mode); err != nil {
		t.Fatal(err)
	}
	if seals != 0 {
		if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, seals); err != nil {
			t.Fatal(err)
		}
	}
	return file
}

func apkRemovalSnapshotTestBytes(t *testing.T, file *os.File) []byte {
	t.Helper()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, info.Size())
	if _, err := file.ReadAt(raw, 0); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAPKRemovalSnapshotRetainsExactBytesAndKernelSeals(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			binding, world, database := apkRemovalSnapshotTestBinding(name)
			originalWorld, originalDatabase := bytes.Clone(world), bytes.Clone(database)
			file, digest, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = file.Close() })
			flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
			if err != nil || flags&unix.FD_CLOEXEC == 0 {
				t.Fatalf("unexpected automatic descriptor inheritance: flags=%d error=%v", flags, err)
			}
			for label, mutate := range map[string]func() error{
				"write":  func() error { _, err := file.WriteAt([]byte("x"), 0); return err },
				"shrink": func() error { return file.Truncate(1) },
				"grow":   func() error { return file.Truncate(apkRemovalSnapshotLimit + 1) },
				"add-seal": func() error {
					_, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_FUTURE_WRITE)
					return err
				},
			} {
				if err := mutate(); !errors.Is(err, unix.EPERM) {
					t.Fatalf("kernel did not reject %s: %v", label, err)
				}
			}
			// A caller's slices and shared descriptor offset cannot rewrite or
			// consume the original state that a later observer must compare.
			world[0] ^= 1
			database[0] ^= 1
			if _, err := file.Seek(17, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				value, err := readAPKRemovalOriginalSnapshot(file, digest, binding)
				if err != nil || !bytes.Equal(value.World, originalWorld) || !bytes.Equal(value.Database, originalDatabase) {
					t.Fatalf("exact original transport failed: %v", err)
				}
				position, err := file.Seek(0, io.SeekCurrent)
				if err != nil || position != 17 {
					t.Fatalf("reader consumed shared descriptor offset: %d, %v", position, err)
				}
				value.World[0] ^= 1
				value.Database[0] ^= 1
			}
		})
	}
}

func TestAPKRemovalSnapshotRejectsSubstitutedIdentity(t *testing.T) {
	binding, world, database := apkRemovalSnapshotTestBinding(baseNativePackageName)
	file, digest, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, name := range []string{"digest", "pid", "start", "boot", "cli", "name", "version", "checksum", "invalid-pid", "zero-start", "zero-boot", "uppercase-boot", "bad-cli"} {
		t.Run(name, func(t *testing.T) {
			changed, expected := binding, digest
			switch name {
			case "digest":
				expected = strings.Repeat("b", 64)
			case "pid":
				changed.PID++
			case "start":
				changed.StartTicks++
			case "boot":
				changed.BootID = "11234567-89ab-cdef-0123-456789abcdef"
			case "cli":
				changed.CLISHA256 = strings.Repeat("b", 64)
			case "name":
				changed.Selected.PackageName = compatibilityNativePackageName
			case "version":
				changed.Selected.InstalledVersion = "v5.00.0"
			case "checksum":
				changed.Selected.APKChecksum = "Q1AQAAAAAAAAAAAAAAAAAAAAAAAAA="
			case "invalid-pid":
				changed.PID = 1
			case "zero-start":
				changed.StartTicks = 0
			case "zero-boot":
				changed.BootID = "00000000-0000-0000-0000-000000000000"
			case "uppercase-boot":
				changed.BootID = strings.ToUpper(binding.BootID)
			case "bad-cli":
				changed.CLISHA256 = "unbound"
			}
			value, err := readAPKRemovalOriginalSnapshot(file, expected, changed)
			if err == nil || value.World != nil || value.Database != nil {
				t.Fatal("substituted identity returned original-state authority")
			}
		})
	}
}

func TestAPKRemovalSnapshotRejectsUnsealedOrRewrittenTransport(t *testing.T) {
	binding, world, database := apkRemovalSnapshotTestBinding(baseNativePackageName)
	original, digest, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	raw := apkRemovalSnapshotTestBytes(t, original)
	for _, name := range []string{"unsealed", "missing-write-seal", "mutable-mode", "extra-executable-mode", "changed-byte", "truncated", "extra-byte", "missing-header", "excessive-header", "closed"} {
		t.Run(name, func(t *testing.T) {
			data, mode, seals := bytes.Clone(raw), os.FileMode(0400), apkRemovalSnapshotSeals
			switch name {
			case "unsealed":
				seals = 0
			case "missing-write-seal":
				seals &^= unix.F_SEAL_WRITE
			case "mutable-mode":
				mode = 0600
			case "extra-executable-mode":
				mode = 0500
			case "changed-byte":
				data[len(data)-1] ^= 1
			case "truncated":
				data = data[:len(data)-1]
			case "extra-byte":
				data = append(data, 0)
			case "missing-header":
				data = data[:4]
			case "excessive-header":
				binary.BigEndian.PutUint32(data[:4], ^uint32(0))
			}
			file := apkRemovalSnapshotTestFile(t, data, mode, seals)
			if name == "closed" {
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
			}
			value, err := readAPKRemovalOriginalSnapshot(file, digest, binding)
			if err == nil || value.World != nil || value.Database != nil {
				t.Fatal("unsafe or rewritten transport was accepted")
			}
		})
	}
	if _, err := readAPKRemovalOriginalSnapshot(nil, digest, binding); err == nil {
		t.Fatal("missing descriptor was accepted")
	}
	disk, err := os.CreateTemp(t.TempDir(), "regular-file")
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	if _, err := disk.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := disk.Chmod(0400); err != nil {
		t.Fatal(err)
	}
	if _, err := readAPKRemovalOriginalSnapshot(disk, digest, binding); err == nil {
		t.Fatal("ordinary named disk file was accepted as immutable anonymous transport")
	}
}

func TestAPKRemovalSnapshotRejectsRehashedMalformedContent(t *testing.T) {
	binding, world, database := apkRemovalSnapshotTestBinding(baseNativePackageName)
	original, _, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	raw := apkRemovalSnapshotTestBytes(t, original)
	length := int(binary.BigEndian.Uint32(raw[:4]))
	var header apkRemovalSnapshotHeader
	if err := decodeAPKTransitionJSON(raw[4:4+length], &header); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"schema", "zero-world", "negative-world", "oversized-world", "zero-database", "oversized-database", "bad-world-hash", "bad-database-hash", "empty-identity", "invalid-database", "ambiguous-world", "noncanonical-json", "duplicate-field", "unknown-field", "zero-header", "oversized-header"} {
		t.Run(name, func(t *testing.T) {
			h, w, db := header, bytes.Clone(world), bytes.Clone(database)
			switch name {
			case "schema":
				h.Schema += "-foreign"
			case "zero-world":
				h.WorldBytes = 0
			case "negative-world":
				h.WorldBytes = -1
			case "oversized-world":
				h.WorldBytes = apkRemovalSnapshotWorldLimit + 1
			case "zero-database":
				h.DatabaseBytes = 0
			case "oversized-database":
				h.DatabaseBytes = maximumAPKInstalledDatabaseSize + 1
			case "bad-world-hash":
				h.WorldSHA256 = strings.Repeat("b", 64)
			case "bad-database-hash":
				h.DatabaseSHA256 = strings.Repeat("b", 64)
			case "empty-identity":
				h.Binding.Selected.PackageName = ""
			case "invalid-database":
				db = bytes.Replace(db, []byte("P:"+binding.Selected.PackageName+"\nV:5.00.1-r0\nA:x86_64"), []byte("P:"+binding.Selected.PackageName+"\nV:5.00.1-r0\nA:unknown"), 1)
				h.DatabaseSHA256 = apkTransitionDigest(db)
				h.DatabaseBytes = int64(len(db))
			case "ambiguous-world":
				w = append(w, []byte("syswarden-base\n")...)
				h.WorldSHA256 = apkTransitionDigest(w)
				h.WorldBytes = int64(len(w))
			}
			hb, err := apkExecutionJSON(h)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "noncanonical-json":
				hb = append([]byte(" "), hb...)
			case "duplicate-field":
				hb = bytes.Replace(hb, []byte(`{"schema":`), []byte(`{"schema":"duplicate","schema":`), 1)
			case "unknown-field":
				hb = bytes.Replace(hb, []byte(`{"schema":`), []byte(`{"unapproved":true,"schema":`), 1)
			}
			var prefix [4]byte
			if len(hb) > apkRemovalSnapshotHeaderLimit {
				t.Fatal("unbounded test header")
			}
			binary.BigEndian.PutUint32(prefix[:], uint32(len(hb))) // #nosec G115 -- Fixture header length is bounded immediately above.
			if name == "zero-header" {
				binary.BigEndian.PutUint32(prefix[:], 0)
			}
			if name == "oversized-header" {
				binary.BigEndian.PutUint32(prefix[:], apkRemovalSnapshotHeaderLimit+1)
			}
			data := append(bytes.Clone(prefix[:]), hb...)
			data = append(data, w...)
			data = append(data, db...)
			file := apkRemovalSnapshotTestFile(t, data, 0400, apkRemovalSnapshotSeals)
			// Even a matching content hash cannot authorize malformed content.
			value, err := readAPKRemovalOriginalSnapshot(file, apkTransitionDigest(data), binding)
			if err == nil || value.World != nil || value.Database != nil {
				t.Fatal("rehashed malformed state was accepted")
			}
		})
	}
}

func TestAPKRemovalSnapshotRefusesInvalidOriginalStateBeforeAllocation(t *testing.T) {
	for _, name := range []string{"pid", "boot", "version", "checksum", "other-identity", "broken-registration", "empty-world", "unowned-world", "empty-database"} {
		t.Run(name, func(t *testing.T) {
			b, w, db := apkRemovalSnapshotTestBinding(baseNativePackageName)
			switch name {
			case "pid":
				b.PID = 0
			case "boot":
				b.BootID = "invalid"
			case "version":
				b.Selected.InstalledVersion = "invalid"
			case "checksum":
				b.Selected.APKChecksum = "invalid"
			case "other-identity":
				db = append(db, []byte("P:syswarden\nV:5.00.1-r0\n\n")...)
			case "broken-registration":
				db = bytes.Replace(db, []byte("f:S"), []byte("f:SF"), 1)
			case "empty-world":
				w = nil
			case "unowned-world":
				w = []byte("syswarden-base\n")
			case "empty-database":
				db = nil
			}
			file, digest, err := sealAPKRemovalOriginalSnapshot(b, w, db)
			if err == nil || file != nil || digest != "" {
				if file != nil {
					_ = file.Close()
				}
				t.Fatal("invalid source returned sealed original authority")
			}
		})
	}
}

func TestAPKRemovalSnapshotTerminalComparisonRejectsCollateralRemoval(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		t.Run(name, func(t *testing.T) {
			binding, world, database := apkRemovalSnapshotTestBinding(name)
			_, _, _, afterWorld, afterDatabase := apkRemovalTestState(name)
			file, digest, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if err := attestAPKRemovalSnapshotResult(file, digest, binding, afterWorld, afterDatabase); err != nil {
				t.Fatal(err)
			}
			// A correct native exit or intact snapshot cannot hide a missing
			// dependency, changed administrator constraint or retained product.
			for _, pair := range [][2][]byte{
				{afterWorld, bytes.SplitN(afterDatabase, []byte("\n\n"), 2)[1]},
				{append(bytes.Clone(afterWorld), []byte("unapproved\n")...), afterDatabase},
				{world, database},
			} {
				if err := attestAPKRemovalSnapshotResult(file, digest, binding, pair[0], pair[1]); err == nil {
					t.Fatal("collateral or incomplete removal passed through sealed transport")
				}
			}
		})
	}
}

func TestAPKRemovalSnapshotExecObserverHelper(t *testing.T) {
	if os.Getenv("SYSWARDEN_TEST_APK_REMOVAL_SNAPSHOT") != "observe" {
		return
	}
	binding, world, database := apkRemovalSnapshotTestBinding(baseNativePackageName)
	file := os.NewFile(3, "inherited-inert-apk-original")
	value, err := readAPKRemovalOriginalSnapshot(file, os.Getenv("SYSWARDEN_TEST_APK_REMOVAL_DIGEST"), binding)
	if err != nil || !bytes.Equal(value.World, world) || !bytes.Equal(value.Database, database) {
		os.Exit(3)
	}
	if _, err := os.Stdout.WriteString(apkTransitionDigest(value.World) + " " + apkTransitionDigest(value.Database) + "\n"); err != nil {
		os.Exit(4)
	}
	os.Exit(0)
}

func TestAPKRemovalSnapshotSurvivesExplicitExecInheritance(t *testing.T) {
	binding, world, database := apkRemovalSnapshotTestBinding(baseNativePackageName)
	file, digest, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, valid := range []bool{true, false} {
		expected := digest
		if !valid {
			expected = strings.Repeat("b", 64)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		command := exec.CommandContext(ctx, executable, "-test.run=^TestAPKRemovalSnapshotExecObserverHelper$") // #nosec G204 -- Reexecutes only the current test binary and one fixed inert observer helper.
		command.Env = []string{"SYSWARDEN_TEST_APK_REMOVAL_SNAPSHOT=observe", "SYSWARDEN_TEST_APK_REMOVAL_DIGEST=" + expected}
		command.ExtraFiles = []*os.File{file}
		output, err := command.CombinedOutput()
		deadlineErr := ctx.Err()
		cancel()
		if deadlineErr != nil {
			t.Fatal(deadlineErr)
		}
		if valid {
			want := apkTransitionDigest(world) + " " + apkTransitionDigest(database) + "\n"
			if err != nil || string(output) != want {
				t.Fatalf("explicit inherited state failed: %v %q", err, output)
			}
		} else {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 3 || len(output) != 0 {
				t.Fatalf("substituted inherited digest was accepted: %v %q", err, output)
			}
		}
	}
}
