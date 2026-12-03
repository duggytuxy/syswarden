//go:build linux

package config

import (
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"syscall"
)

// APKHookDirectoryOrigin identifies the original shared directory while an
// authenticated historical upgrade still holds it. It conveys no ownership.
type APKHookDirectoryOrigin struct {
	Schema           string `json:"schema"`
	Disposition      string `json:"disposition"`
	Device           uint64 `json:"device"`
	Inode            uint64 `json:"inode"`
	HandleSHA256     string `json:"handle_sha256"`
	BirthSeconds     int64  `json:"birth_seconds"`
	BirthNanoseconds uint32 `json:"birth_nanoseconds"`
}

const APKHookDirectoryDisposition = "preserve-original-with-inert-retired-gate-until-reviewed-native-erasure"

const APKHookDirectoryOriginSchema = "syswarden-apk-hook-directory-origin/v1"

// VerifyAPKHookDirectoryOriginInventory binds a held original to the exact
// directory-only inventory that preceded the authenticated native transaction.
func VerifyAPKHookDirectoryOriginInventory(origin *APKHookDirectoryOrigin, nativeHooks []byte) error {
	var hooks apkDebtNativeHookProposal
	if nativeDebtJSON(nativeHooks, &hooks) != nil || origin == nil || origin.Schema != APKHookDirectoryOriginSchema || origin.Disposition != APKHookDirectoryDisposition || origin.Device == 0 || origin.Inode == 0 ||
		!nativeDebtHex(origin.HandleSHA256) || origin.BirthSeconds <= 0 || origin.BirthNanoseconds >= 1e9 {
		return errors.New("APK hook directory origin is invalid")
	}
	return verifyAPKOriginalEmptyHookInventory(hooks, origin.Device, origin.Inode, syscall.S_IFDIR|0755)
}

func verifyAPKOriginalEmptyHookInventory(hooks apkDebtNativeHookProposal, device, inode uint64, mode uint32) error {
	names := []string{".", "etc", "etc/apk", "etc/apk/commit_hooks.d", "lib", "lib/apk", "lib/apk/commit_hooks.d"}
	if len(hooks.Entries) != len(names) {
		return errors.New("APK hook directory origin requires a previously empty directory")
	}
	for i, entry := range hooks.Entries {
		if entry.Path != names[i] || entry.LinkTarget != "" || entry.Content != nil {
			return errors.New("APK hook directory origin inventory differs")
		}
		if i == len(names)-1 {
			if !entry.Absent || entry.Identity != (nativeDebtFileIdentity{}) {
				return errors.New("APK hook directory origin requires the alternate directory to be absent")
			}
			continue
		}
		id := entry.Identity
		if entry.Absent || id.Device == 0 || id.Inode == 0 || id.Mode&syscall.S_IFMT != syscall.S_IFDIR || id.Mode&0022 != 0 || id.UID != 0 || id.GID != 0 {
			return errors.New("APK hook directory origin ancestry is invalid")
		}
		if entry.Path == "etc/apk/commit_hooks.d" && (id.Mode != mode || id.Device != device || id.Inode != inode) {
			return errors.New("APK hook directory origin differs from the approved original")
		}
	}
	return nil
}

// APKHookFileGeneration identifies a single filesystem object across independent
// calls. A handle is observed by descriptor and is never reopened.
type APKHookFileGeneration struct {
	HandleSHA256     string `json:"handle_sha256"`
	BirthSeconds     int64  `json:"birth_seconds"`
	BirthNanoseconds uint32 `json:"birth_nanoseconds"`
}

// APKFilesystemHandleSHA256 preserves the existing launcher handle wire format.
func APKFilesystemHandleSHA256(fd int, name string, flags int) (string, error) {
	handle, _, err := unix.NameToHandleAt(fd, name, flags)
	if err != nil {
		return "", err
	}
	if handle.Size() == 0 || handle.Size() > 128 {
		return "", errors.New("unusable APK filesystem object handle")
	}
	raw, err := json.Marshal(struct {
		Type int32  `json:"type"`
		Data []byte `json:"data"`
	}{handle.Type(), handle.Bytes()})
	if err != nil {
		return "", err
	}
	return nativeDebtDigest(append(raw, '\n')), nil
}

func ObserveAPKHookFileGeneration(file *os.File) (APKHookFileGeneration, error) {
	if file == nil {
		return APKHookFileGeneration{}, errors.New("APK hook object is not held")
	}
	fd := int(file.Fd())
	var st unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BTIME, &st); err != nil {
		return APKHookFileGeneration{}, err
	}
	if st.Mask&unix.STATX_BTIME == 0 || st.Btime.Sec <= 0 || st.Btime.Nsec >= 1e9 {
		return APKHookFileGeneration{}, errors.New("APK hook object birth is unavailable")
	}
	handle, err := APKFilesystemHandleSHA256(fd, "", unix.AT_EMPTY_PATH)
	if err != nil {
		return APKHookFileGeneration{}, err
	}
	return APKHookFileGeneration{handle, st.Btime.Sec, st.Btime.Nsec}, nil
}
