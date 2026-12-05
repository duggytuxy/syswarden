//go:build linux

package wireguardstate

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
)

var syncPolicyDurabilityFile = func(file *os.File) error { return file.Sync() }

// ConfirmInactiveOpenRCPolicyCompletion repairs durability uncertainty only
// for the already exact completed pair and retained service-fence lineage.
// It neither edits bytes nor changes services, runtime or ownership history.
func ConfirmInactiveOpenRCPolicyCompletion(root string, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return errors.New("policy completion requires retained host exclusion")
	}
	if err := guard(); err != nil {
		return err
	}
	state, err := InspectPolicyTransition(root, uid, gid)
	if err != nil || !state.Complete || state.State != "complete" {
		return errors.Join(errors.New("policy files are not complete"), err)
	}
	source, err := state.OriginalPolicy()
	if err != nil {
		return err
	}
	fence, err := InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil || !fence.Retired || !fence.BindsOwnedPolicy(source, fence.ApprovalSHA256) {
		return errors.Join(errors.New("policy service-fence lineage is incomplete"), err)
	}
	check := func() error {
		if err := guard(); err != nil {
			return err
		}
		current, err := InspectPolicyTransition(root, uid, gid)
		if err != nil || !reflect.DeepEqual(current, state) {
			return errors.Join(errors.New("completed policy changed during synchronization"), err)
		}
		currentFence, err := InspectOpenRCPolicyFence(root, uid, gid)
		if err != nil || !reflect.DeepEqual(currentFence, fence) {
			return errors.Join(errors.New("completed policy fence changed during synchronization"), err)
		}
		return nil
	}
	records := []Artifact{state.serverLive, state.manifestLive, *state.Receipt, *state.ServerArchive, *state.ManifestArchive, *fence.Intent, *fence.Receipt, *fence.Retained}
	return synchronizePolicyArtifacts(root, uid, gid, records, []string{"/etc/wireguard", "/etc/conf.d"}, check)
}

func syncExactPolicyArtifact(root string, record Artifact, uid, gid uint32, guard func() error) (result error) {
	if err := guard(); err != nil {
		return err
	}
	directory, err := openPinnedDirectory(root, filepath.Dir(record.Path), uid, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, directory.file.Close()) }()
	current, _, err := captureAt(directory, filepath.Base(record.Path), record.Path, uid, gid, maximumOwnedArtifactBytes)
	if err != nil || !sameArtifact(current, record) {
		return errors.Join(errors.New("policy artifact changed before synchronization"), err)
	}
	fd, err := unix.Openat(int(directory.file.Fd()), filepath.Base(record.Path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), record.Path)
	defer func() { result = errors.Join(result, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	st, err := validateOwnedFileInfo(record.Path, info, uid, gid)
	if err != nil || uint64(st.Dev) != record.Device || st.Ino != record.Inode {
		return errors.Join(errors.New("policy synchronization descriptor changed"), err)
	}
	if err := guard(); err != nil {
		return err
	}
	if err := syncPolicyDurabilityFile(file); err != nil {
		return err
	}
	current, _, err = captureAt(directory, filepath.Base(record.Path), record.Path, uid, gid, maximumOwnedArtifactBytes)
	if err != nil || !sameArtifact(current, record) {
		return errors.Join(errors.New("policy artifact changed during synchronization"), err)
	}
	return guard()
}
