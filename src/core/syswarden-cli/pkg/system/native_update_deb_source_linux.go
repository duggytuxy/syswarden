//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// SourcePayloadSHA256 has always committed to this ordered, compact JSON array.
// Preserve its original field names, order and newline-free digest input.
type nativeUpdateObservedMember struct {
	Member   nativeUpdateMember
	Identity apkTransitionIdentity
}

const debSourcePayloadName = "deb-source-payload.json"

func parseDEBSourcePayload(raw []byte, expected string) (nativeActivationRuntimeFile, error) {
	var source nativeActivationRuntimeFile
	if len(raw) == 0 || len(raw) > 16<<20 || raw[len(raw)-1] != '\n' || apkTransitionDigest(raw[:len(raw)-1]) != expected {
		return source, errors.New("DEB source payload differs from the approved original observation")
	}
	var entries []nativeUpdateObservedMember
	if err := decodeAPKTransitionJSON(raw, &entries); err != nil {
		return source, err
	}
	for _, item := range entries {
		if item.Member.Path != qualificationPackageCLIPath {
			continue
		}
		if source.Identity.Inode != 0 || item.Member.Kind != "file" || item.Member.Mode != 0750 ||
			item.Member.Size != item.Identity.Size || item.Identity.Device == 0 {
			return nativeActivationRuntimeFile{}, errors.New("DEB original payload has an invalid or duplicate CLI")
		}
		source = nativeActivationRuntimeFile{Identity: item.Identity, SHA256: item.Member.SHA256}
		if !nativeRepairRuntimeFile(source, 0750) {
			return nativeActivationRuntimeFile{}, errors.New("DEB original CLI metadata is unsafe")
		}
	}
	if source.Identity.Inode == 0 {
		return source, errors.New("DEB original payload lacks its installed CLI")
	}
	return source, nil
}

func readDEBSourcePayload(preparation *pinnedServiceDirectory, expected string) (nativeActivationRuntimeFile, error) {
	raw, err := readAPKTransitionBytes(preparation, debSourcePayloadName, 16<<20)
	if err != nil {
		return nativeActivationRuntimeFile{}, err
	}
	return parseDEBSourcePayload(raw, expected)
}

// Review may fill an absent preimage from an older, unarmed preparation while
// every source identity can still match the previously approved digest. Hook,
// recovery and closed-history readers never synthesize a missing input.
func retainDEBSourcePayload(ctx context.Context, host string, preparation *pinnedServiceDirectory, plan *nativeUpdatePreparation) (_ nativeActivationRuntimeFile, result error) {
	var empty nativeActivationRuntimeFile
	expected := plan.Original.SourcePayloadSHA256
	if value, err := readDEBSourcePayload(preparation, expected); !errors.Is(err, os.ErrNotExist) {
		return value, err
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	var entries []nativeUpdateObservedMember
	for _, member := range plan.Source.Archive.Members {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		info, err := root.Lstat(member.Path)
		if err != nil {
			return empty, err
		}
		entries = append(entries, nativeUpdateObservedMember{member, apkTransitionStat(info.Sys().(*syscall.Stat_t))})
	}
	raw, err := apkExecutionJSON(entries)
	if err != nil {
		return empty, err
	}
	if _, err := parseDEBSourcePayload(raw, expected); err != nil {
		return empty, err
	}
	// An interrupted writer leaves no named staging file. Linkat publishes
	// only a complete synced inode and cannot overwrite another writer.
	fd, err := unix.Openat(preparation.fd, ".", unix.O_RDWR|unix.O_CLOEXEC|unix.O_TMPFILE, 0600)
	if err != nil {
		return empty, err
	}
	file := os.NewFile(uintptr(fd), debSourcePayloadName)
	defer func() { result = errors.Join(result, file.Close()) }()
	if err := file.Chmod(0600); err != nil {
		return empty, err
	}
	if _, err := file.Write(raw); err != nil {
		return empty, err
	}
	if err := file.Sync(); err != nil {
		return empty, err
	}
	err = unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", file.Fd()), preparation.fd, debSourcePayloadName, unix.AT_SYMLINK_FOLLOW)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return empty, err
	}
	if err := preparation.sync(); err != nil {
		return empty, err
	}
	return readDEBSourcePayload(preparation, expected)
}
