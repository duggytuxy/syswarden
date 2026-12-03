//go:build linux

package system

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// Copy exactly the authenticated length without changing the source offset.
// The consumer verifies the sealed bytes against the signed artifact digest.
func copySealedNativeArchive(original *os.File, size int64, name string) (*os.File, error) {
	if original == nil || size <= 0 || size > maxPackageBytes {
		return nil, errors.New("invalid native archive for immutable snapshot")
	}
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	reference := os.NewFile(uintptr(fd), name)
	if _, err := io.CopyN(reference, io.NewSectionReader(original, 0, size), size); err != nil {
		return nil, errors.Join(err, reference.Close())
	}
	seals := unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if _, err := unix.FcntlInt(reference.Fd(), unix.F_ADD_SEALS, seals); err != nil {
		return nil, errors.Join(err, reference.Close())
	}
	return reference, nil
}
