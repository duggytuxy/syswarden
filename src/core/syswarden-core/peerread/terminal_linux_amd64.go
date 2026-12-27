package peerread

import (
	"bytes"
	"context"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
	v5 "syswarden-core/contracts/v5"
)

// OpenBlockFiles provides read-only inputs for one trusted local launch.
// Pass the page as stdin and the grant as descriptor 3. The caller must
// close both files and reauthorize at launch if delivery is deferred.
// The resolver has the same lifetime requirements as ReadBlockPage.
// A kernel without non-executable sealed memory cannot use this path.
func (r *Reader) OpenBlockFiles(ctx context.Context, row Row, investigation []byte,
	current func() (BlockAccess, error), resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) (*os.File, *os.File, error) {
	var page, grant *os.File
	_, err := r.readBlock(ctx, row, investigation, current, resolve, func(delivery v5.BlockDelivery) error {
		var err error
		page, err = sealedBlockInput(delivery.Page)
		if err != nil {
			return ErrAuthority
		}
		grant, err = sealedBlockInput(delivery.Grant)
		return err
	})
	if err != nil {
		if page != nil {
			_ = page.Close()
		}
		if grant != nil {
			_ = grant.Close()
		}
		return nil, nil, ErrAuthority
	}
	return page, grant, nil
}

const freezeBlock = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL

func sealedBlockInput(data []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("syswarden-review", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return nil, ErrAuthority
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Fchmod(fd, 0400); err != nil {
		return nil, ErrAuthority
	}
	if n, err := unix.Write(fd, data); err != nil || n != len(data) {
		return nil, ErrAuthority
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, freezeBlock); err != nil {
		return nil, ErrAuthority
	}
	// Reopen rather than dup so the receiver has a separate read offset
	// and cannot inherit an open file description with write access.
	read, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrAuthority
	}
	if !matchesSealedInput(fd, read, data) {
		_ = unix.Close(read)
		return nil, ErrAuthority
	}
	return os.NewFile(uintptr(read), "sealed-block-input"), nil
}

// Check the immutable bytes, not just their length. Pread preserves the
// zero offset required by the viewer.
func matchesSealedInput(fd, read int, data []byte) bool {
	flags, err := unix.FcntlInt(uintptr(read), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		return false
	}
	var before, after unix.Stat_t
	seals, err := unix.FcntlInt(uintptr(read), unix.F_GET_SEALS, 0)
	const required = freezeBlock | unix.F_SEAL_EXEC
	if err != nil || seals&required != required || unix.Fstat(fd, &before) != nil || unix.Fstat(read, &after) != nil ||
		before.Dev != after.Dev || before.Ino != after.Ino || after.Nlink != 0 || after.Size != int64(len(data)) ||
		after.Mode != unix.S_IFREG|0400 || int64(after.Uid) != int64(os.Geteuid()) {
		return false
	}
	got := make([]byte, len(data))
	n, err := unix.Pread(read, got, 0)
	return err == nil && n == len(got) && bytes.Equal(got, data)
}
