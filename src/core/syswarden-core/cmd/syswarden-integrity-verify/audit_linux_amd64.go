package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"syswarden-core/capsule"
)

// Explicit private projection of IntegrityDeliveryReview. This record
// confirms the check before release. It cannot attest to receipt of output.
type privateReview struct {
	Attempt         string    `json:"attempt"`
	RecipientSHA256 string    `json:"recipient_sha256"`
	VerifierSHA256  string    `json:"verifier_sha256"`
	ProofSHA256     string    `json:"proof_sha256"`
	CheckedAt       time.Time `json:"checked_at"`
}

type localAudit struct {
	dir, file     *os.File
	parent, stamp unix.Stat_t
	name          string
	data          []byte
}

func verifyRecorded(proof, input []byte, resolve func() (capsule.IntegrityDeliveryGrant, error), dir *os.File) bool {
	a := localAudit{dir: dir}
	if unix.Fstat(int(dir.Fd()), &a.parent) != nil || !a.directoryOK() {
		return false
	}
	report, err := capsule.VerifyAuditedIntegrityDelivery(proof, input, resolve, a.record)
	defer clear(a.data)
	if a.file == nil {
		return false
	}
	// The last permit lookup can fail or observe a changed audit entry.
	// Keep every disputed file in place, even on a partial write.
	ok := err == nil && report.Authentic && report.Redacted && a.confirm()
	return a.file.Close() == nil && ok
}

func noPrivateACL(fd int) bool {
	for _, key := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		if _, err := unix.Fgetxattr(fd, key, nil); err != unix.ENODATA && err != unix.EOPNOTSUPP {
			return false
		}
	}
	return true
}

func (a *localAudit) directoryOK() bool {
	fd := int(a.dir.Fd())
	flags, err := unix.FcntlInt(a.dir.Fd(), unix.F_GETFL, 0)
	var st unix.Stat_t
	return err == nil && flags&(unix.O_ACCMODE|unix.O_PATH) == unix.O_RDONLY &&
		unix.Fstat(fd, &st) == nil && st.Mode == unix.S_IFDIR|0700 && st.Nlink > 0 &&
		int64(st.Uid) == int64(os.Geteuid()) && st.Dev == a.parent.Dev && st.Ino == a.parent.Ino &&
		st.Gid == a.parent.Gid && noPrivateACL(fd)
}

// Hold the original descriptor through the grant refresh and match its
// metadata to the named entry at every check. Positional reads can set atime.
func (a *localAudit) fileStamp() (unix.Stat_t, bool) {
	var st, entry unix.Stat_t
	fd := int(a.file.Fd())
	if !a.directoryOK() || unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFREG|0600 ||
		st.Nlink != 1 || st.Uid != a.parent.Uid || st.Dev != a.parent.Dev || !noPrivateACL(fd) ||
		unix.Fstatat(int(a.dir.Fd()), a.name, &entry, unix.AT_SYMLINK_NOFOLLOW) != nil || entry != st {
		return unix.Stat_t{}, false
	}
	st.Atim = unix.Timespec{}
	return st, true
}

func (a *localAudit) confirm() bool {
	before, ok := a.fileStamp()
	if !ok || before != a.stamp || before.Size != int64(len(a.data)) {
		return false
	}
	data := readExact(a.file, before.Size)
	defer clear(data)
	after, ok := a.fileStamp()
	return ok && after == before && bytes.Equal(data, a.data)
}

// The capsule library supplies the random attempt ID. Exclusive creation
// refuses duplicate attempts without opening any existing directory entry.
func (a *localAudit) record(review capsule.IntegrityDeliveryReview) (capsule.IntegrityDeliveryReview, error) {
	var denied capsule.IntegrityDeliveryReview
	if a.file != nil || !a.directoryOK() || review.Attempt == "" || strings.ContainsAny(review.Attempt, "/\x00") {
		return denied, capsule.ErrCapsule
	}
	raw, err := json.Marshal(privateReview{review.Attempt, review.RecipientSHA256, review.VerifierSHA256, review.ProofSHA256, review.CheckedAt})
	if err != nil {
		return denied, capsule.ErrCapsule
	}
	a.data, a.name = raw, "review-"+review.Attempt+".json"
	fd, err := unix.Openat(int(a.dir.Fd()), a.name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return denied, capsule.ErrCapsule
	}
	a.file = os.NewFile(uintptr(fd), "review")
	initial, ok := a.fileStamp()
	if !ok || initial.Size != 0 {
		return denied, capsule.ErrCapsule
	}
	n, err := a.file.WriteAt(raw, 0)
	if err != nil || n != len(raw) {
		return denied, capsule.ErrCapsule
	}
	a.stamp, ok = a.fileStamp()
	if !ok || initial.Ino != a.stamp.Ino || initial.Gid != a.stamp.Gid ||
		a.file.Sync() != nil || a.dir.Sync() != nil || !a.confirm() {
		return denied, capsule.ErrCapsule
	}
	return review, nil
}
