package response

import (
	"bytes"
	"os"

	"golang.org/x/sys/unix"
	"syswarden-core/capsule"
)

// VerifyReceived checks a separately received redacted capsule against the
// verifier's own private journal. Borrow both open handles under independent
// read authorization. The caller must protect the inputs, supply the current
// assessment time and keep custody for the entire call. Neither path names
// nor remote bytes select the journal slot, keys, expected head or approval.
func (v OfflineReview) VerifyReceived(directory, incoming *os.File, now int64) (capsule.Report, error) {
	if directory == nil || incoming == nil || !nonzeroPin(v.CapsuleSHA256) {
		return capsule.Report{}, ErrProjection
	}
	raw, first, ok := readReceived(incoming)
	if !ok || fingerprint(raw) != v.CapsuleSHA256 {
		return capsule.Report{}, ErrProjection
	}
	history := watchHistory(directory, v.Request.Trust.Expected)
	if history == nil {
		return capsule.Report{}, ErrProjection
	}
	receipt, err := RecoverReviewed(directory, v.Request, v.ApprovalSHA256, v.HeadSHA256, now)
	if err != nil {
		return capsule.Report{}, ErrProjection
	}
	report, err := verifyReview(receipt, v.Request, v.Trust, raw, RedactedOnly, now)
	if err != nil || report.Complete {
		return capsule.Report{}, ErrProjection
	}
	if !sameReceived(incoming, raw, first) || !history() {
		return capsule.Report{}, ErrProjection
	}
	return report, nil
}

func sameReceived(file *os.File, raw []byte, first unix.Stat_t) bool {
	again, last, ok := readReceived(file)
	return ok && first == last && bytes.Equal(raw, again)
}

// Borrow one private transfer or two distinct files for a signed append.
// The caller chooses the review mode before reading any transferred bytes.
func watchReceived(prefix, next *os.File) ([]byte, []byte, func() bool) {
	prior, first, ok := readReceived(prefix)
	if !ok {
		return nil, nil, nil
	}
	if next == nil {
		return prior, nil, func() bool { return sameReceived(prefix, prior, first) }
	}
	raw, second, ok := readReceived(next)
	if !ok || first.Dev == second.Dev && first.Ino == second.Ino {
		return nil, nil, nil
	}
	return prior, raw, func() bool {
		return sameReceived(prefix, prior, first) && sameReceived(next, raw, second)
	}
}

// Read at offset zero without consuming the caller's cursor. A size check
// precedes the bounded read. One extra byte detects growth or a false EOF.
func readReceived(file *os.File) ([]byte, unix.Stat_t, bool) {
	return readPrivateEvidence(file, capsule.MaxBytes)
}

func readPrivateEvidence(file *os.File, limit int64) ([]byte, unix.Stat_t, bool) {
	if file == nil {
		return nil, unix.Stat_t{}, false
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return nil, unix.Stat_t{}, false
	}
	var info unix.Stat_t
	var data []byte
	err = conn.Control(func(fd uintptr) {
		flags, e := unix.FcntlInt(fd, unix.F_GETFL, 0)
		if e != nil || flags&(unix.O_ACCMODE|unix.O_PATH) != unix.O_RDONLY ||
			unix.Fstat(int(fd), &info) != nil || !trusted(info, unix.S_IFREG|0600) ||
			info.Nlink != 1 || info.Size <= 0 || info.Size > limit {
			return
		}
		block := make([]byte, info.Size+1)
		n, e := unix.Pread(int(fd), block, 0)
		var after unix.Stat_t
		if e != nil || int64(n) != info.Size || unix.Fstat(int(fd), &after) != nil {
			return
		}
		// Reading can itself update atime. Retain the identity, mode,
		// size and modification and status times across both reads.
		info.Atim, after.Atim = unix.Timespec{}, unix.Timespec{}
		if after == info {
			data = block[:n]
		}
	})
	return data, info, err == nil && len(data) > 0
}
