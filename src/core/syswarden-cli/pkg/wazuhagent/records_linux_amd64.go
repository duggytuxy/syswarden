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

func readRecord(dir *os.File, name string) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errPending
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }()
	const max = 4096
	st, err := f.Stat()
	uid := os.Geteuid()
	if uid < 0 || uid > 1<<32-1 || err != nil || st.Size() <= 0 || st.Size() > max || !privateFile(f, uint32(uid), st.Size()) {
		return nil, errPending
	}
	var before, after, named unix.Stat_t
	if unix.Fstat(fd, &before) != nil {
		return nil, errPending
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) != st.Size() || unix.Fstat(fd, &after) != nil ||
		unix.Fstatat(int(dir.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		before.Dev != named.Dev || before.Ino != named.Ino || before.Ctim != after.Ctim ||
		after.Ctim != named.Ctim || before.Mtim != after.Mtim || after.Mtim != named.Mtim ||
		!privateFile(f, uint32(uid), st.Size()) {
		return nil, errPending
	}
	return raw, nil
}

// Reopening a completed pair does not grant package ownership. A crash,
// mismatched request or changed configuration requires independent review.
func verifyRecords(dir *os.File, host Host, scope Scope) error {
	if !recorded(dir, intentName) && !recorded(dir, outcomeName) {
		return nil
	}
	raw, err := readRecord(dir, intentName)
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
	result, err := readRecord(dir, outcomeName)
	if err != nil {
		return err
	}
	expected, err := outcome(digest, host)
	if err != nil || !bytes.Equal(result, expected) {
		return errPending
	}
	return nil
}
