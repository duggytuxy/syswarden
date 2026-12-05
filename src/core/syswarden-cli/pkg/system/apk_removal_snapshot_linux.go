//go:build linux

package system

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkRemovalSnapshotSchema = "syswarden-apk-removal-original/v1"
const apkRemovalSnapshotHeaderLimit = 4096
const apkRemovalSnapshotWorldLimit = 1 << 20
const apkRemovalSnapshotLimit = 4 + apkRemovalSnapshotHeaderLimit + apkRemovalSnapshotWorldLimit + maximumAPKInstalledDatabaseSize
const apkRemovalSnapshotSeals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL

var apkRemovalBootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// The caller must establish these original identities independently and retain
// them across execution. A digest or a self-described sealed file is not native
// removal authority. This component neither opens host state nor executes APK.
type apkRemovalSnapshotBinding struct {
	Selected   apkRemovalNativeIdentity `json:"selected"`
	BootID     string                   `json:"boot_id"`
	PID        int                      `json:"pid"`
	StartTicks uint64                   `json:"start_ticks"`
	CLISHA256  string                   `json:"cli_sha256"`
}

type apkRemovalSnapshotHeader struct {
	Schema         string                    `json:"schema"`
	Binding        apkRemovalSnapshotBinding `json:"binding"`
	WorldBytes     int64                     `json:"world_bytes"`
	DatabaseBytes  int64                     `json:"database_bytes"`
	WorldSHA256    string                    `json:"world_sha256"`
	DatabaseSHA256 string                    `json:"database_sha256"`
}

type apkRemovalOriginalSnapshot struct {
	World    []byte
	Database []byte
}

func validateAPKRemovalSnapshotBinding(binding apkRemovalSnapshotBinding) error {
	if binding.PID <= 1 || binding.PID > 1<<31-1 || binding.StartTicks == 0 ||
		!apkRemovalBootIDPattern.MatchString(binding.BootID) || binding.BootID == "00000000-0000-0000-0000-000000000000" ||
		!validSHA256(binding.CLISHA256) || !validNativeProductPackageName(binding.Selected.PackageName) ||
		!validAPKRetentionChecksum(binding.Selected.APKChecksum) || binding.Selected.InstalledVersion == "" {
		return errors.New("APK removal snapshot lacks exact original identity binding")
	}
	return nil
}

// sealAPKRemovalOriginalSnapshot preserves the exact original world and native
// database in one bounded, immutable anonymous file. It stays close-on-exec;
// admitting a future descriptor handoff is a separate caller obligation.
func sealAPKRemovalOriginalSnapshot(binding apkRemovalSnapshotBinding, world, database []byte) (_ *os.File, _ string, result error) {
	if err := validateAPKRemovalSnapshotBinding(binding); err != nil {
		return nil, "", err
	}
	if _, err := apkRemovalOriginalDatabase(database, binding.Selected); err != nil {
		return nil, "", err
	}
	if _, err := apkRemovalRetainedWorld(world, binding.Selected); err != nil {
		return nil, "", err
	}
	header := apkRemovalSnapshotHeader{apkRemovalSnapshotSchema, binding, int64(len(world)), int64(len(database)), apkTransitionDigest(world), apkTransitionDigest(database)}
	raw, err := apkExecutionJSON(header)
	if err != nil || len(raw) == 0 || len(raw) > apkRemovalSnapshotHeaderLimit {
		return nil, "", errors.Join(errors.New("APK removal snapshot header exceeds its bound"), err)
	}
	fd, err := unix.MemfdCreate("syswarden-apk-removal-original", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, "", err
	}
	file := os.NewFile(uintptr(fd), "syswarden-apk-removal-original")
	if file == nil {
		return nil, "", errors.Join(errors.New("APK removal snapshot descriptor is unavailable"), unix.Close(fd))
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, file.Close())
		}
	}()
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(raw))) // #nosec G115 -- Header length is positive and bounded to 4096 above.
	for _, block := range [][]byte{length[:], raw, world, database} {
		n, err := file.Write(block)
		if err != nil || n != len(block) {
			return nil, "", errors.Join(io.ErrShortWrite, err)
		}
	}
	if err := file.Chmod(0400); err != nil {
		return nil, "", err
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, apkRemovalSnapshotSeals); err != nil {
		return nil, "", err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, "", err
	}
	digest, err := digestAPKRemovalSnapshot(file)
	if err != nil {
		return nil, "", err
	}
	if _, err := readAPKRemovalOriginalSnapshot(file, digest, binding); err != nil {
		return nil, "", err
	}
	return file, digest, nil
}

func attestAPKRemovalSnapshotFile(file *os.File) (syscall.Stat_t, error) {
	if file == nil {
		return syscall.Stat_t{}, errors.New("APK removal original snapshot descriptor is absent")
	}
	info, err := file.Stat()
	if err != nil {
		return syscall.Stat_t{}, err
	}
	identity, ok := info.Sys().(*syscall.Stat_t)
	if !ok || identity.Mode != syscall.S_IFREG|0400 || identity.Nlink != 0 ||
		int64(identity.Uid) != int64(os.Geteuid()) || int64(identity.Gid) != int64(os.Getegid()) ||
		identity.Size <= 4 || identity.Size > apkRemovalSnapshotLimit {
		return syscall.Stat_t{}, errors.New("APK removal snapshot is not a bounded private anonymous file")
	}
	seals, err := unix.FcntlInt(file.Fd(), unix.F_GET_SEALS, 0)
	if err != nil || seals != apkRemovalSnapshotSeals {
		return syscall.Stat_t{}, errors.Join(errors.New("APK removal snapshot is not fully sealed"), err)
	}
	return *identity, nil
}

func digestAPKRemovalSnapshot(file *os.File) (string, error) {
	info, err := attestAPKRemovalSnapshotFile(file)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(file, 0, info.Size))
	if err != nil || n != info.Size {
		return "", errors.Join(errors.New("APK removal snapshot digest is incomplete"), err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// Reading uses explicit offsets and does not consume shared descriptor state.
// The independently retained digest and binding must both match before any
// original bytes can be used by the terminal native-state observer.
func readAPKRemovalOriginalSnapshot(file *os.File, digest string, binding apkRemovalSnapshotBinding) (apkRemovalOriginalSnapshot, error) {
	empty := apkRemovalOriginalSnapshot{}
	if !validSHA256(digest) {
		return empty, errors.New("APK removal original snapshot digest is invalid")
	}
	if err := validateAPKRemovalSnapshotBinding(binding); err != nil {
		return empty, err
	}
	before, err := attestAPKRemovalSnapshotFile(file)
	if err != nil {
		return empty, err
	}
	observed, err := digestAPKRemovalSnapshot(file)
	if err != nil || observed != digest {
		return empty, errors.Join(errors.New("APK removal original snapshot digest changed"), err)
	}
	var prefix [4]byte
	if _, err := file.ReadAt(prefix[:], 0); err != nil {
		return empty, err
	}
	length := int64(binary.BigEndian.Uint32(prefix[:]))
	if length == 0 || length > apkRemovalSnapshotHeaderLimit || 4+length >= before.Size {
		return empty, errors.New("APK removal snapshot header length is invalid")
	}
	raw := make([]byte, length)
	if _, err := file.ReadAt(raw, 4); err != nil {
		return empty, err
	}
	var header apkRemovalSnapshotHeader
	if err := decodeAPKTransitionJSON(raw, &header); err != nil {
		return empty, err
	}
	if header.Schema != apkRemovalSnapshotSchema || header.Binding != binding ||
		header.WorldBytes <= 0 || header.WorldBytes > apkRemovalSnapshotWorldLimit ||
		header.DatabaseBytes <= 0 || header.DatabaseBytes > maximumAPKInstalledDatabaseSize ||
		4+length+header.WorldBytes+header.DatabaseBytes != before.Size ||
		!validSHA256(header.WorldSHA256) || !validSHA256(header.DatabaseSHA256) {
		return empty, errors.New("APK removal original snapshot header differs from its binding or bounds")
	}
	value := apkRemovalOriginalSnapshot{World: make([]byte, header.WorldBytes), Database: make([]byte, header.DatabaseBytes)}
	if _, err := file.ReadAt(value.World, 4+length); err != nil {
		return empty, err
	}
	if _, err := file.ReadAt(value.Database, 4+length+header.WorldBytes); err != nil {
		return empty, err
	}
	if apkTransitionDigest(value.World) != header.WorldSHA256 || apkTransitionDigest(value.Database) != header.DatabaseSHA256 {
		return empty, errors.New("APK removal original snapshot content differs from its header")
	}
	if _, err := apkRemovalOriginalDatabase(value.Database, binding.Selected); err != nil {
		return empty, err
	}
	if _, err := apkRemovalRetainedWorld(value.World, binding.Selected); err != nil {
		return empty, err
	}
	after, err := attestAPKRemovalSnapshotFile(file)
	if err != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode ||
		before.Uid != after.Uid || before.Gid != after.Gid || before.Size != after.Size ||
		before.Nlink != after.Nlink || before.Mtim != after.Mtim || before.Ctim != after.Ctim {
		return empty, errors.Join(fmt.Errorf("APK removal original snapshot identity changed while reading"), err)
	}
	return value, nil
}

// An intact transport is only an input to the independent terminal comparison.
// Native exit status, payload cleanup and administrator runtime preservation
// remain separate obligations and cannot be inferred from this return value.
func attestAPKRemovalSnapshotResult(file *os.File, digest string, binding apkRemovalSnapshotBinding, world, database []byte) error {
	original, err := readAPKRemovalOriginalSnapshot(file, digest, binding)
	if err != nil {
		return err
	}
	return attestAPKRemovalNativeState(original.World, original.Database, world, database, binding.Selected)
}
