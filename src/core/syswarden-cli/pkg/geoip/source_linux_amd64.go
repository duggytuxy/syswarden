package geoip

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const maxMindSourceBytes = 64 << 20

var errMaxMindSource = errors.New("private MaxMind source unavailable, changed or outside review limits")

// MaxMindLocalSource identifies bytes observed during a private review.
// It neither authenticates the publisher nor establishes MMDB semantics.
type MaxMindLocalSource struct {
	DatabaseSHA256, PolicySHA256 [sha256.Size]byte
	Bytes, RemainingSeconds      int64
}

type maxMindSourceIdentity struct {
	parent, file unix.Stat_t
}

func maxMindSourceStat(dir int, name string) (maxMindSourceIdentity, bool) {
	var parent, file unix.Stat_t
	if unix.Fstat(dir, &parent) != nil || int(parent.Uid) != os.Geteuid() ||
		parent.Mode&^0200 != unix.S_IFDIR|0500 ||
		unix.Fstatat(dir, name, &file, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		file.Uid != parent.Uid || file.Mode&^0200 != unix.S_IFREG|0400 ||
		file.Nlink != 1 || file.Size <= 0 || file.Size > maxMindSourceBytes {
		return maxMindSourceIdentity{}, false
	}
	// Reading can change access times. Keep all other metadata, including
	// both change times, even if the new permissions would also be valid.
	parent.Atim, file.Atim = unix.Timespec{}, unix.Timespec{}
	return maxMindSourceIdentity{parent, file}, true
}

func sameMaxMindSource(file *os.File, before unix.Stat_t) bool {
	var st unix.Stat_t
	if unix.Fstat(int(file.Fd()), &st) != nil {
		return false
	}
	st.Atim = unix.Timespec{}
	return st == before
}

// CheckLocalMaxMindSource compares the file named for the approved edition
// in an independently trusted, held directory with a retained projection.
// Keep review inputs immutable. The clock supplies UTC Unix seconds.
func CheckLocalMaxMindSource(dir *os.File, review MaxMindReview, limit MaxMindRetentionLimit, clock func() int64) (MaxMindLocalSource, error) {
	var empty MaxMindLocalSource
	if dir == nil || clock == nil {
		return empty, errMaxMindSource
	}
	// Pin the caller's descriptor during each lookup. Never keep a raw
	// directory descriptor across clock calls that may close the file.
	parent, err := dir.SyscallConn()
	if err != nil {
		return empty, errMaxMindSource
	}
	start := clock()
	if !limit.permits(review.Policy, start) {
		return empty, errMaxMindSource
	}
	fresh, err := review.Preview.Revalidate(review.Generation, review.Policy, review.ReviewedAt, start)
	if err != nil {
		return empty, err
	}
	remaining := func(at int64) int64 {
		return min(limit.DeleteBy-at, review.Policy.MaxAgeSeconds-(at-fresh.BuildEpoch))
	}
	ready := clock()
	if ready < start || remaining(ready) <= 0 {
		return empty, errMaxMindSource
	}
	// Revalidation limits Edition to the two exact country database names.
	name := fresh.Edition + ".mmdb"
	var before, after maxMindSourceIdentity
	var ok bool
	var fd int
	var openErr error
	err = parent.Control(func(raw uintptr) {
		before, ok = maxMindSourceStat(int(raw), name)
		if ok {
			fd, openErr = unix.Openat2(int(raw), name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
			})
		}
	})
	if err != nil || !ok || openErr != nil {
		return empty, errMaxMindSource
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { _ = file.Close() }()
	if !sameMaxMindSource(file, before.file) {
		return empty, errMaxMindSource
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, before.file.Size+1))
	if err != nil || n != before.file.Size || [sha256.Size]byte(hash.Sum(nil)) != fresh.DatabaseSHA256 {
		return empty, errMaxMindSource
	}
	end := clock()
	err = parent.Control(func(raw uintptr) { after, ok = maxMindSourceStat(int(raw), name) })
	if end < ready || remaining(end) <= 0 || err != nil || !ok || after != before || !sameMaxMindSource(file, before.file) {
		return empty, errMaxMindSource
	}
	return MaxMindLocalSource{fresh.DatabaseSHA256, fresh.PolicySHA256, n, remaining(end)}, nil
}
