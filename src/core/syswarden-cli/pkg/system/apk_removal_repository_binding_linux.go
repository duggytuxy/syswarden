//go:build linux

package system

import "golang.org/x/sys/unix"

const (
	apkRemovalRepositoryFD     = 8
	apkRemovalRepositorySeals  = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL | unix.F_SEAL_EXEC
	apkRemovalRepositorySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

type apkRemovalRepositoryBinding struct {
	Descriptor int                   `json:"descriptor"`
	Identity   apkTransitionIdentity `json:"identity"`
	SHA256     string                `json:"sha256"`
	Seals      int                   `json:"seals"`
}

func (b apkRemovalRepositoryBinding) valid() bool {
	i := b.Identity
	return b.Descriptor == apkRemovalRepositoryFD && b.Seals == apkRemovalRepositorySeals && b.SHA256 == apkRemovalRepositorySHA256 &&
		i.Device != 0 && i.Inode != 0 && i.Mode == unix.S_IFREG|0400 && i.UID == 0 && i.GID == 0 && i.Links == 0 && i.Size == 0 &&
		i.ModifiedSec >= 0 && i.ModifiedNS >= 0 && i.ModifiedNS < 1e9 && i.ChangedSec >= 0 && i.ChangedNS >= 0 && i.ChangedNS < 1e9
}
