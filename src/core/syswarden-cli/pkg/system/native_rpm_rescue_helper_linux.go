//go:build linux

package system

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

type rpmRescueHelperVolume struct {
	Schema               string                      `json:"schema"`
	Execution            string                      `json:"execution"`
	RootFilesystemSHA256 string                      `json:"root_filesystem_sha256"`
	Ext4InodeGeneration  uint32                      `json:"ext4_inode_generation"`
	Helper               nativeActivationRuntimeFile `json:"helper"`
}

// Require a named, single-link helper on the same ext4 superblock as the
// approved root and its journal. The generation distinguishes inode reuse.
func observeRPMRescueHelperVolume(d *pinnedServiceDirectory, execution, volume string) (_ rpmRescueHelperVolume, result error) {
	var v rpmRescueHelperVolume
	if d == nil || !validSHA256(execution) || !validSHA256(volume) {
		return v, errors.New("stopped helper has no approved execution or volume")
	}
	f, err := d.root.OpenFile(nativeUpdateHelper, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return v, err
	}
	defer func() { result = errors.Join(result, f.Close()) }()
	var parent, root unix.Stat_t
	if err := errors.Join(unix.Fstat(d.fd, &parent), unix.Stat("/", &root)); err != nil {
		return v, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &fs); err != nil || fs.Type != unix.EXT4_SUPER_MAGIC {
		return v, errors.Join(errors.New("stopped helper lacks an ext4 filesystem"), err)
	}
	fsID, err := rpmRescueFilesystemID(f)
	if err != nil || apkTransitionDigest([]byte("syswarden-rpm-rescue-filesystem/v1\n"+fsID)) != volume {
		return v, errors.Join(errors.New("stopped helper filesystem differs from the approved volume"), err)
	}
	generation := func() (uint32, error) {
		// Linux AMD64 FS_IOC_GETVERSION is _IOR('v', 1, long).
		raw, err := unix.IoctlGetInt(int(f.Fd()), 0x80087601)
		return uint32(raw), err // #nosec G115 -- The ext4 inode generation is an unsigned 32-bit kernel value.
	}
	before, err := generation()
	if err != nil || before == 0 {
		return v, errors.Join(errors.New("ext4 helper generation is unavailable"), err)
	}
	helper, err := historicalNativeFile(f)
	if err != nil {
		return v, err
	}
	st := helper.Identity
	if st.Device != parent.Dev || parent.Dev != root.Dev || st.Mode != unix.S_IFREG|0700 || st.UID != 0 || st.GID != 0 || st.Links != 1 {
		return v, errors.New("stopped helper is outside the protected journal and target root")
	}
	named, err := d.root.Lstat(nativeUpdateHelper)
	if err != nil || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != st {
		return v, errors.Join(errors.New("stopped helper changed while binding its volume"), err)
	}
	after, err := generation()
	if err != nil || before != after {
		return v, errors.Join(errors.New("stopped helper ext4 generation changed"), err)
	}
	return rpmRescueHelperVolume{"syswarden-rpm-rescue-helper-volume/v1", execution, volume, before, helper}, nil
}

func (original rpmRescueHelperVolume) matchesCold(current rpmRescueHelperVolume) bool {
	if original.Helper.Identity.Device == 0 || current.Helper.Identity.Device == 0 || original.Ext4InodeGeneration == 0 || !validSHA256(original.RootFilesystemSHA256) {
		return false
	}
	// Both observations separately proved their live device against the same
	// filesystem UUID. All other metadata and the held file digest must match.
	original.Helper.Identity.Device = current.Helper.Identity.Device
	return original == current
}
