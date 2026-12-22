//go:build linux && amd64

package wazuhagent

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func outcome(request string, host Host) ([]byte, error) {
	return json.Marshal(struct {
		Schema             string
		RequestSHA256      string
		Agent              Host
		EnrollmentVerified bool
		DeliveryVerified   bool
	}{"syswarden.wazuh-agent-result.v1", request, host, false, false})
}

// Keep the inode open across callbacks. A new file with the same bytes,
// mode and owner must not replace the record during this transaction.
type recoveryRecord struct {
	file    *os.File
	initial unix.Stat_t
}

func sameRecord(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid &&
		a.Nlink == b.Nlink && a.Size == b.Size && a.Ctim == b.Ctim && a.Mtim == b.Mtim
}

func openRecord(dir *os.File, name string) (*recoveryRecord, error) {
	fd, err := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, errPending
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	uid := os.Geteuid()
	if uid < 0 || uid > 1<<32-1 || unix.Fstat(fd, &st) != nil || st.Size <= 0 || st.Size > 4096 || !privateFile(f, uint32(uid), st.Size) {
		_ = f.Close()
		return nil, errPending
	}
	return &recoveryRecord{file: f, initial: st}, nil
}

func (r *recoveryRecord) unchanged(dir *os.File) bool {
	var held, named unix.Stat_t
	return unix.Fstat(int(r.file.Fd()), &held) == nil && sameRecord(r.initial, held) &&
		unix.Fstatat(int(dir.Fd()), r.file.Name(), &named, unix.AT_SYMLINK_NOFOLLOW) == nil && sameRecord(held, named)
}

func (r *recoveryRecord) read(dir *os.File) ([]byte, error) {
	raw, err := io.ReadAll(io.NewSectionReader(r.file, 0, r.initial.Size+1))
	if err != nil || int64(len(raw)) != r.initial.Size || !r.unchanged(dir) {
		return nil, errPending
	}
	return raw, nil
}

func (r *recoveryRecord) matches(dir *os.File, expected []byte) bool {
	raw, err := r.read(dir)
	return err == nil && bytes.Equal(raw, expected)
}

// Hold both records through the host and policy recheck. An observation
// grants no package ownership and cannot hide a new or interrupted request.
func verifyRecords(dir *os.File, host Host, scope Scope, recheck func() error) error {
	if dir == nil || (!recorded(dir, intentName) && !recorded(dir, outcomeName)) {
		if err := recheck(); err != nil {
			return err
		}
		if dir != nil && (recorded(dir, intentName) || recorded(dir, outcomeName)) {
			return errPending
		}
		return nil
	}
	intent, err := openRecord(dir, intentName)
	if err != nil {
		return err
	}
	defer func() { _ = intent.file.Close() }()
	raw, err := intent.read(dir)
	if err != nil {
		return err
	}
	var parsed review
	if json.Unmarshal(raw, &parsed) != nil || parsed.ValidUntil <= 0 {
		return errPending
	}
	original := Host{Family: host.Family, Platform: host.Platform}
	want, err := makeReview(scope, original, time.Unix(parsed.ValidUntil-1, 0))
	if err != nil || want != parsed {
		return errPending
	}
	canonical, digest, err := want.encode()
	if err != nil || !bytes.Equal(canonical, raw) {
		return errPending
	}
	result, err := openRecord(dir, outcomeName)
	if err != nil {
		return err
	}
	defer func() { _ = result.file.Close() }()
	expected, err := outcome(digest, host)
	if err != nil || !result.matches(dir, expected) || !intent.unchanged(dir) {
		return errPending
	}
	if err := recheck(); err != nil {
		return err
	}
	if !intent.matches(dir, raw) || !result.matches(dir, expected) || !intent.unchanged(dir) {
		return errPending
	}
	return nil
}
