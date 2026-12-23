package journal

import (
	"os"

	"golang.org/x/sys/unix"
)

// PublicationIdentity captures metadata only. The caller must already hold
// a private read lease. It neither authenticates content nor replaces a
// locked ReadBoundWindow, and cannot detect changes between observations.
type PublicationIdentity struct {
	directory, segment, checkpoint unix.Stat_t
}

// ObservePublication checks the two direct children of an authorized
// directory handle. Never follow a replacement link or open a device.
// An unrelated write in the same journal directory can invalidate a review.
func ObservePublication(directory *os.File, name string) (PublicationIdentity, error) {
	if directory == nil || !validName(name) {
		return PublicationIdentity{}, ErrUnsafeStorage
	}
	raw, err := directory.SyscallConn()
	if err != nil {
		return PublicationIdentity{}, ErrUnsafeStorage
	}
	var id PublicationIdentity
	pending, checkpoint := checkpointNames(name)
	ok := false
	err = raw.Control(func(fd uintptr) {
		var after, unused unix.Stat_t
		ok = unix.Fstat(int(fd), &id.directory) == nil && privateDirectory(id.directory) &&
			unix.Fstatat(int(fd), pending, &unused, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT &&
			unix.Fstatat(int(fd), name, &id.segment, unix.AT_SYMLINK_NOFOLLOW) == nil && privateFile(id.segment) &&
			unix.Fstatat(int(fd), checkpoint, &id.checkpoint, unix.AT_SYMLINK_NOFOLLOW) == nil && privateFile(id.checkpoint) &&
			(id.segment.Dev != id.checkpoint.Dev || id.segment.Ino != id.checkpoint.Ino) &&
			unix.Fstat(int(fd), &after) == nil && sameStamp(id.directory, after)
	})
	if err != nil || !ok {
		return PublicationIdentity{}, ErrUnsafeStorage
	}
	return id, nil
}

// Matches compares the same metadata as a sealed segment read, excluding
// access time because the required replay may update it.
func (id PublicationIdentity) Matches(directory *os.File, name string) bool {
	other, err := ObservePublication(directory, name)
	return err == nil && sameStamp(id.directory, other.directory) &&
		sameStamp(id.segment, other.segment) && sameStamp(id.checkpoint, other.checkpoint)
}
