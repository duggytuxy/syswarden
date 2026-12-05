//go:build linux

package system

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNativeRPMDatabaseWriteSetRejectsUnclassifiedEvents(t *testing.T) {
	for _, test := range []struct {
		name, member string
		watch, mask  uint32
		accept       bool
	}{
		{"main-write", "rpmdb.sqlite", 7, unix.IN_MODIFY, true},
		{"wal-create", "rpmdb.sqlite-wal", 7, unix.IN_CREATE, true},
		{"shm-delete", "rpmdb.sqlite-shm", 7, unix.IN_DELETE, true},
		{"foreign-watch", "rpmdb.sqlite", 8, unix.IN_MODIFY, false},
		{"negative-watch", "rpmdb.sqlite", 0xffffffff, unix.IN_MODIFY, false},
		{"signed-overflow", "rpmdb.sqlite", 0x80000007, unix.IN_MODIFY, false},
		{"queue-overflow", "", 0xffffffff, unix.IN_Q_OVERFLOW, false},
		{"empty-mask", "rpmdb.sqlite", 7, 0, false},
		{"main-replacement", "rpmdb.sqlite", 7, unix.IN_CREATE, false},
		{"main-deletion", "rpmdb.sqlite", 7, unix.IN_DELETE, false},
		{"lock-close", ".rpm.lock", 7, unix.IN_CLOSE_WRITE, true},
		{"lock-write", ".rpm.lock", 7, unix.IN_MODIFY, false},
		{"lock-write-close", ".rpm.lock", 7, unix.IN_CLOSE_WRITE | unix.IN_MODIFY, false},
		{"lock-attributes", ".rpm.lock", 7, unix.IN_ATTRIB, false},
		{"lock-create", ".rpm.lock", 7, unix.IN_CREATE, false},
		{"lock-delete", ".rpm.lock", 7, unix.IN_DELETE, false},
		{"lock-foreign-close", ".rpm.lock", 8, unix.IN_CLOSE_WRITE, false},
		{"lock-move-close", ".rpm.lock", 7, unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO, false},
		{"marker-write", ".rpmdbdirsymlink_created", 7, unix.IN_MODIFY, false},
		{"marker-create", ".rpmdbdirsymlink_created", 7, unix.IN_CREATE, false},
		{"marker-remove", ".rpmdbdirsymlink_created", 7, unix.IN_DELETE, false},
		{"marker-close", ".rpmdbdirsymlink_created", 7, unix.IN_CLOSE_WRITE, false},
		{"foreign-member", "history.sqlite", 7, unix.IN_MODIFY, false},
		{"move", "rpmdb.sqlite-wal", 7, unix.IN_MOVED_TO, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			wire := make([]byte, 16+len(test.member)+1)
			binary.NativeEndian.PutUint32(wire, test.watch)
			binary.NativeEndian.PutUint32(wire[4:], test.mask)
			binary.NativeEndian.PutUint32(wire[12:], rpmIdentityFixtureUint32(len(test.member)+1))
			copy(wire[16:], test.member)
			set := nativeRPMDatabaseWriteSet{watchDescriptor: 7}
			if err := set.events(wire); (err == nil) != test.accept {
				t.Fatal("database event classification changed", err)
			}
			if err := set.events(wire[:15]); err == nil {
				t.Fatal("truncated event admitted")
			}
			if err := set.events(wire[:len(wire)-1]); err == nil {
				t.Fatal("truncated member admitted")
			}
		})
	}
}
