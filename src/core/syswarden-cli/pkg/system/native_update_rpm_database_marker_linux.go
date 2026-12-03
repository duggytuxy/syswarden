//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const nativeRPMDatabaseMarker = nativeRPMDatabaseDirectory + "/.rpmdbdirsymlink_created"

// Distribution RPM relocation can retain this empty marker. Observe its exact
// protected presence or absence as immutable input. It never belongs to the
// SQLite write set and is never created, removed or repaired by this consumer.
func retainNativeRPMDatabaseMarker(source *nativeRPMQuerySource) error {
	parent := source.dirs[nativeRPMDatabaseDirectory]
	if parent == nil {
		return errors.New("RPM database marker lacks its retained parent")
	}
	fd, err := unix.Openat(parent.fd, filepath.Base(nativeRPMDatabaseMarker), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		source.absent[nativeRPMDatabaseMarker] = true
		return nil
	}
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), nativeRPMDatabaseMarker)
	source.files[nativeRPMDatabaseMarker] = file
	info, err := file.Stat()
	if err != nil {
		return err
	}
	identity, err := nativeRPMQueryInfo(info, source.uid, source.gid, false)
	if err != nil || identity.Size != 0 || identity.Mode != 0644 {
		return errors.Join(errors.New("RPM relocation marker is not the protected empty native input"), err)
	}
	digest, err := nativeRPMQueryHash(file)
	if err != nil || digest != apkTransitionDigest(nil) {
		return errors.Join(errors.New("RPM relocation marker bytes changed during retention"), err)
	}
	source.images[nativeRPMDatabaseMarker] = nativeRPMQueryImage{nativeRPMDatabaseMarker, identity, digest}
	return nil
}
