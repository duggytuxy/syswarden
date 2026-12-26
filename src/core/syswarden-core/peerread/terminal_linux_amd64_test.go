package peerread

import (
	"context"
	"io"
	"math"
	"testing"

	"golang.org/x/sys/unix"
	v5 "syswarden-core/contracts/v5"
)

func TestRecordedBlockSealsBeforeFinalAuthorization(t *testing.T) {
	checkRecordedBlock(t, 3, func(r *Reader, ctx context.Context, row Row, raw []byte, current func() (BlockAccess, error), resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) ([]byte, error) {
		page, grant, err := r.OpenBlockFiles(ctx, row, raw, current, resolve)
		if err != nil {
			if page != nil || grant != nil {
				t.Fatal("private descriptors escaped a failed review")
			}
			return nil, err
		}
		defer func() { _ = page.Close() }()
		defer func() { _ = grant.Close() }()
		for _, fd := range []uintptr{page.Fd(), grant.Fd()} {
			flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0)
			if err != nil || flags&unix.FD_CLOEXEC == 0 {
				t.Fatal("unexpected automatic inheritance")
			}
			flags, err = unix.FcntlInt(fd, unix.F_GETFL, 0)
			if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
				t.Fatal("unexpected access mode")
			}
			seals, err := unix.FcntlInt(fd, unix.F_GET_SEALS, 0)
			const required = unix.F_SEAL_EXEC | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL | unix.F_SEAL_WRITE
			if err != nil || seals&required != required {
				t.Fatal("incomplete descriptor seals")
			}
		}
		if _, err := grant.WriteAt([]byte("x"), 0); err == nil {
			t.Fatal("writable grant")
		}
		data, err := io.ReadAll(io.LimitReader(grant, 1025))
		const expected = `{"Schema":"syswarden.block-page-grant.v1","Scope":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Selection":"5bef77583c4ca0d37cb595e98561576c0f63fa839cf272967112c72899086bb5","Revision":7,"SHA256":"d0649eab1a8ff53e61aae951a041aba555976e48ed1b0d3884e598eb30cf9623"}`
		if err != nil || string(data) != expected {
			t.Fatal("misbound grant", err)
		}
		return io.ReadAll(io.LimitReader(page, 8193))
	})
}

func TestSealedBlockInputRechecksBytes(t *testing.T) {
	file, err := sealedBlockInput([]byte("private"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	raw, err := file.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var original, changed bool
	if err := raw.Control(func(fd uintptr) {
		if fd > math.MaxInt32 {
			return
		}
		original = matchesSealedInput(int(fd), int(fd), []byte("private"))
		changed = matchesSealedInput(int(fd), int(fd), []byte("altered"))
	}); err != nil || !original || changed {
		t.Fatal("immutable readback failed", err)
	}
	if pos, err := file.Seek(0, io.SeekCurrent); err != nil || pos != 0 {
		t.Fatal("offset changed", err)
	}
}
