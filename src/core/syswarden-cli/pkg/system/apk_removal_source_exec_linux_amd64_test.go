//go:build linux && amd64

package system

import (
	"context"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func sourceExecPacketFixture() (apkRemovalSourceExecPacket, apkNativeProcess) {
	image := nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Device: 1, Inode: 2, Mode: unix.S_IFREG | 0500, Links: 1, Size: 128}, SHA256: strings.Repeat("a", 64)}
	current := apkNativeProcess{PID: 42, ParentPID: 10, Start: 99, Executable: image}
	old := current
	old.Executable.Identity.Inode = 1
	p := apkRemovalSourceExecPacket{Schema: apkRemovalSourceExecSchema, Entry: apkRemovalKeeperEntryPacket{Schema: apkRemovalKeeperEntrySchema, Challenge: strings.Repeat("b", 64), Outside: old, Source: image, Manifest: []byte("manifest"), Signature: []byte("signature")}, BackupLeaf: apkRemovalSourceBackupPrefix + strings.Repeat("c", 64), Directory: apkTransitionIdentity{Mode: unix.S_IFDIR | 0700}, Files: map[string]nativeActivationRuntimeFile{}}
	for _, name := range apkRemovalSourceBackupNames {
		p.Files[name] = nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Mode: unix.S_IFREG | 0400, Links: 1, Size: 128}, SHA256: strings.Repeat("d", 64)}
	}
	p.Files["launch-source"] = image
	for name, raw := range map[string][]byte{"manifest.json": p.Entry.Manifest, "manifest.sig": p.Entry.Signature} {
		value := p.Files[name]
		value.SHA256 = apkTransitionDigest(raw)
		p.Files[name] = value
	}
	return p, current
}

func TestAPKRemovalSourceExecPacketIsObservationOnly(t *testing.T) {
	p, current := sourceExecPacketFixture()
	if err := validateAPKRemovalSourceExecPacket(p, current); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"short-name", "foreign-name", "same-inode", "different-pid", "different-start", "different-parent", "different-image", "extra-file", "missing-file", "writable-file", "hardlink", "manifest-replay"} {
		t.Run(kind, func(t *testing.T) {
			p, current := sourceExecPacketFixture()
			switch kind {
			case "short-name":
				p.BackupLeaf = "x"
			case "foreign-name":
				p.BackupLeaf = "administrator-backup-" + strings.Repeat("c", 64)
			case "same-inode":
				p.Entry.Outside.Executable = current.Executable
			case "different-pid":
				current.PID++
			case "different-start":
				current.Start++
			case "different-parent":
				current.ParentPID++
			case "different-image":
				current.Executable.SHA256 = strings.Repeat("e", 64)
			case "extra-file":
				p.Files["administrator-file"] = p.Files["source.apk"]
			case "missing-file":
				delete(p.Files, "source-intent.json")
			case "writable-file", "hardlink":
				value := p.Files["source.apk"]
				if kind == "writable-file" {
					value.Identity.Mode = unix.S_IFREG | 0600
				} else {
					value.Identity.Links = 2
				}
				p.Files["source.apk"] = value
			case "manifest-replay":
				p.Entry.Manifest = []byte("different signed bytes")
			}
			if err := validateAPKRemovalSourceExecPacket(p, current); err == nil {
				t.Fatal("changed exec observation admitted")
			}
		})
	}
	// Parsing observations never creates the original pre-exec owner token.
	missing := &apkRemovalSourceBackup{}
	if err := missing.ExecGuardedOutside(context.Background()); err == nil {
		t.Fatal("data-only source backup issued an exec")
	}
}

func TestAPKRemovalSourceExecReservationPreservesOccupiedDescriptor(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "source-reference")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, apkRemovalSourceExecFirstFD)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	var before unix.Stat_t
	if err := unix.Fstat(apkRemovalSourceExecFirstFD, &before); err != nil {
		t.Fatal(err)
	}
	files := make([]*os.File, 9)
	for i := range files {
		files[i] = file
	}
	if reserved, err := reserveAPKRemovalSourceExecFDs(files); err == nil || len(reserved) != 0 {
		t.Fatal("occupied original descriptor was replaced or partial duplicates escaped", err)
	}
	var after unix.Stat_t
	if err := unix.Fstat(apkRemovalSourceExecFirstFD, &after); err != nil || before != after {
		t.Fatal("refusal changed the existing descriptor", err)
	}
	if _, err := file.Stat(); err != nil {
		t.Fatal("refusal closed the borrowed original reference", err)
	}
}

func TestAPKRemovalSourceBackupCopyAndFailedAttemptRefuse(t *testing.T) {
	original := &apkRemovalSourceBackup{}
	original.owner = original
	copy := apkRemovalSourceBackup{owner: original}
	if err := copy.ExecGuardedOutside(context.Background()); err == nil {
		t.Fatal("copied original backup owner issued exec")
	}
	if err := copy.Close(); err == nil {
		t.Fatal("copied owner released original references")
	}
	if err := original.ExecGuardedOutside(context.Background()); err == nil || !original.attempted {
		t.Fatal("failed original attempt was not consumed", err)
	}
	if err := original.ExecGuardedOutside(context.Background()); err == nil {
		t.Fatal("failed original source exec was replayed")
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
}
