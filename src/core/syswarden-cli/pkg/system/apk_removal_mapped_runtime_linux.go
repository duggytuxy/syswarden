//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type apkRemovalRuntimeBinding struct {
	Path string                      `json:"path"`
	File nativeActivationRuntimeFile `json:"file"`
}

type apkRemovalMappedRuntimeObservation struct {
	Native       apkNativeProcess `json:"native"`
	InputsSHA256 string           `json:"inputs_sha256"`
	MapsSHA256   string           `json:"maps_sha256"`
	Objects      int              `json:"objects"`
}

type apkRemovalRuntimeMapping struct {
	Address, Path, Permissions string
	Inode                      uint64
}

func apkRemovalRuntimePath(name string) bool {
	if len(name) < 2 || len(name) > 4096 || !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return false
	}
	for _, ch := range []byte(name) {
		if ch <= ' ' || ch >= 127 || ch == '\\' {
			return false
		}
	}
	return true
}

// These records describe file mappings, not their bytes or package provenance.
// The observer opens each kernel map_files object; a maps pathname or device
// display alone must never be treated as the identity of a retained file.
func parseAPKRemovalRuntimeMappings(raw []byte) ([]apkRemovalRuntimeMapping, error) {
	refuse := errors.New("APK mapped runtime is malformed or outside the bounded profile")
	if len(raw) == 0 || len(raw) > 1<<20 || raw[len(raw)-1] != '\n' || bytes.ContainsAny(raw, "\x00\r") {
		return nil, refuse
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) > 8192 {
		return nil, refuse
	}
	var result []apkRemovalRuntimeMapping
	var end uint64
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 5 || len(fields) > 6 {
			return nil, refuse
		}
		rangeParts := strings.Split(fields[0], "-")
		device := strings.Split(fields[3], ":")
		if len(rangeParts) != 2 || len(device) != 2 || len(fields[1]) != 4 {
			return nil, refuse
		}
		start, e1 := strconv.ParseUint(rangeParts[0], 16, 64)
		limit, e2 := strconv.ParseUint(rangeParts[1], 16, 64)
		offset, e3 := strconv.ParseUint(fields[2], 16, 64)
		major, e4 := strconv.ParseUint(device[0], 16, 32)
		minor, e5 := strconv.ParseUint(device[1], 16, 32)
		inode, e6 := strconv.ParseUint(fields[4], 10, 64)
		if errors.Join(e1, e2, e3, e4, e5, e6) != nil || start == 0 || start < end || start >= limit ||
			start%4096 != 0 || limit%4096 != 0 || offset%4096 != 0 || fields[4] != strconv.FormatUint(inode, 10) ||
			!strings.ContainsRune("r-", rune(fields[1][0])) || !strings.ContainsRune("w-", rune(fields[1][1])) ||
			!strings.ContainsRune("x-", rune(fields[1][2])) || fields[1][3] != 'p' || fields[1][1:3] == "wx" {
			return nil, refuse
		}
		// map_files names use unpadded lower-case hexadecimal addresses.
		address := fmt.Sprintf("%x-%x", start, limit)
		if fields[0] != fmt.Sprintf("%08x-%08x", start, limit) {
			return nil, refuse
		}
		end = limit
		name := ""
		if len(fields) == 6 {
			name = fields[5]
		}
		if inode == 0 {
			if major != 0 || minor != 0 || offset != 0 {
				return nil, refuse
			}
			if fields[1][2] == 'x' {
				if name != "[vdso]" && name != "[vsyscall]" || fields[1][1] != '-' {
					return nil, refuse
				}
			} else {
				switch name {
				case "", "[heap]", "[stack]", "[vvar]", "[vvar_vclock]":
				default:
					return nil, refuse
				}
			}
			continue
		}
		if !apkRemovalRuntimePath(name) || major == 0 && minor == 0 {
			return nil, refuse
		}
		result = append(result, apkRemovalRuntimeMapping{address, name, fields[1], inode})
	}
	if len(result) == 0 {
		return nil, refuse
	}
	return result, nil
}

func apkRemovalRuntimeBindingsDigest(bindings []apkRemovalRuntimeBinding) (string, error) {
	if len(bindings) == 0 || len(bindings) > 128 {
		return "", errors.New("APK mapped runtime lacks a bounded independent inventory")
	}
	var total int64
	previous := ""
	for _, binding := range bindings {
		id := binding.File.Identity
		if !apkRemovalRuntimePath(binding.Path) || binding.Path <= previous || !validSHA256(binding.File.SHA256) ||
			id.Inode == 0 || id.Links != 1 || id.Size < 64 || id.Size > 64<<20 {
			return "", errors.New("APK mapped runtime inventory repeats, omits or mixes an input")
		}
		total += id.Size
		previous = binding.Path
	}
	if total > 128<<20 {
		return "", errors.New("APK mapped runtime exceeds its aggregate byte bound")
	}
	raw, err := apkExecutionJSON(bindings)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}

// Bind the original child's actual mapped files to independently supplied exact
// inputs. map_files access denial is a refusal, never permission to substitute
// a pathname read. This also avoids comparing Btrfs stat devices with the
// different superblock device displayed in maps.
//
// This read-only point-in-time observation does not authenticate an APK version,
// prove startup search resolution, prevent later dlopen or memory changes, or
// retain a continuous exclusion lease. No hook is acknowledged by this helper.
func observeAPKRemovalMappedRuntime(ctx context.Context, native apkNativeProcess, bindings []apkRemovalRuntimeBinding) (_ apkRemovalMappedRuntimeObservation, result error) {
	var empty apkRemovalMappedRuntimeObservation
	if ctx == nil || native.ParentPID != os.Getpid() || native.PID <= 1 || native.PID == os.Getpid() {
		return empty, errors.New("APK mapped runtime requires the original child")
	}
	return readAPKRemovalMappedObjects(ctx, native, bindings)
}

// Only the original direct-child entry above and the retained preparation or
// keeper lineage observers may call this read-only implementation. No path can
// substitute pathname files for the actual kernel map_files descriptions.
func readAPKRemovalMappedObjects(ctx context.Context, native apkNativeProcess, bindings []apkRemovalRuntimeBinding) (_ apkRemovalMappedRuntimeObservation, result error) {
	var empty apkRemovalMappedRuntimeObservation
	if ctx == nil || native.PID <= 1 || native.PID == os.Getpid() {
		return empty, errors.New("APK mapped object read lacks its admitted original process")
	}
	digest, err := apkRemovalRuntimeBindingsDigest(bindings)
	if err != nil {
		return empty, err
	}
	current, err := observeAPKNativeProcess(ctx, native.PID)
	if err != nil || current != native {
		return empty, errors.Join(errors.New("APK mapped runtime process changed"), err)
	}
	process, err := os.OpenRoot(fmt.Sprintf("/proc/%d", native.PID))
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, process.Close()) }()
	raw, err := readBoundedFirewallRemovalProcFile(process, "maps", 1<<20)
	if err != nil {
		return empty, err
	}
	mappings, err := parseAPKRemovalRuntimeMappings(raw)
	if err != nil {
		return empty, err
	}
	expected := make(map[string]nativeActivationRuntimeFile, len(bindings))
	for _, binding := range bindings {
		expected[binding.Path] = binding.File
	}
	files := map[string]*os.File{}
	defer func() {
		for _, file := range files {
			result = errors.Join(result, file.Close())
		}
	}()
	nativeFound := false
	for _, mapping := range mappings {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		wanted, ok := expected[mapping.Path]
		if !ok || wanted.Identity.Inode != mapping.Inode {
			return empty, errors.New("APK process mapped an unbound runtime input")
		}
		// The PID and range come from validated kernel records. Following this
		// procfs magic link deliberately opens the actual mapping's backing file.
		file, err := os.Open(fmt.Sprintf("/proc/%d/map_files/%s", native.PID, mapping.Address)) // #nosec G304 -- Validated live kernel PID and canonical bounded hexadecimal address range.
		if err != nil {
			return empty, fmt.Errorf("open exact APK mapped object: %w", err)
		}
		info, statErr := file.Stat()
		if statErr != nil {
			return empty, errors.Join(statErr, file.Close())
		}
		st, valid := info.Sys().(*syscall.Stat_t)
		if !valid || !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || info.Mode().Perm()&0022 != 0 ||
			int64(st.Uid) != int64(os.Geteuid()) || int64(st.Gid) != int64(os.Getegid()) || apkTransitionStat(st) != wanted.Identity {
			return empty, errors.Join(errors.New("APK mapped object metadata differs from its protected binding"), file.Close())
		}
		if files[mapping.Path] != nil {
			if err := file.Close(); err != nil {
				return empty, err
			}
			continue
		}
		files[mapping.Path] = file
		if _, err := unix.Fgetxattr(int(file.Fd()), "security.capability", nil); !errors.Is(err, unix.ENODATA) {
			return empty, errors.Join(errors.New("APK mapped object capability absence is unproven"), err)
		}
		wire, err := io.ReadAll(io.NewSectionReader(file, 0, info.Size()))
		if err != nil || int64(len(wire)) != info.Size() || apkTransitionDigest(wire) != wanted.SHA256 ||
			!bytes.Equal(wire[:7], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1}) || wire[18] != 62 || wire[19] != 0 {
			return empty, errors.Join(errors.New("APK mapped object bytes differ from the bound AMD64 image"), err)
		}
		nativeFound = nativeFound || wanted == native.Executable
	}
	if len(files) != len(expected) || !nativeFound {
		return empty, errors.New("APK mapped runtime omits an expected object or the original executable")
	}
	for name, file := range files {
		info, err := file.Stat()
		if err != nil || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != expected[name].Identity {
			return empty, errors.Join(errors.New("APK mapped object changed during observation"), err)
		}
	}
	after, err := readBoundedFirewallRemovalProcFile(process, "maps", 1<<20)
	if err != nil || !bytes.Equal(raw, after) {
		return empty, errors.Join(errors.New("APK mapped runtime changed during observation"), err)
	}
	current, err = observeAPKNativeProcess(ctx, native.PID)
	if err != nil || current != native {
		return empty, errors.Join(errors.New("APK mapped runtime lost its original process"), err)
	}
	return apkRemovalMappedRuntimeObservation{native, digest, apkTransitionDigest(raw), len(files)}, ctx.Err()
}
