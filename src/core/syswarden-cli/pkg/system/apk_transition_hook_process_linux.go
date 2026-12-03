//go:build linux

package system

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type apkNativeProcess struct {
	PID        int                         `json:"pid"`
	ParentPID  int                         `json:"parent_pid"`
	Start      uint64                      `json:"start"`
	Executable nativeActivationRuntimeFile `json:"executable"`
}

// Follow only the kernel links needed for package verification, relative to
// the same process directory used for its bounded stat or cmdline reads.
func openAPKProcessEvidence(process *os.Root, name string) (*os.File, error) {
	if name != "exe" && name != "fd/3" {
		return nil, errors.New("unexpected APK process evidence")
	}
	parent, err := process.Open(".")
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(parent.Fd()), &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, errors.Join(errors.New("APK process evidence requires procfs"), err, parent.Close())
	}
	fd, openErr := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	closeErr := parent.Close()
	if openErr != nil {
		return nil, errors.Join(openErr, closeErr)
	}
	file := os.NewFile(uintptr(fd), name)
	if closeErr != nil {
		return nil, errors.Join(closeErr, file.Close())
	}
	return file, nil
}

func parseAPKNativeProcessStat(raw []byte, pid int) (int, uint64, error) {
	text := string(raw)
	end := strings.LastIndex(text, ") ")
	if pid <= 1 || len(raw) > 8192 || !strings.HasPrefix(text, strconv.Itoa(pid)+" (") || end < 0 {
		return 0, 0, errors.New("APK process stat is malformed")
	}
	fields := strings.Fields(text[end+2:])
	if len(fields) < 20 || len(fields[0]) != 1 || !strings.Contains("RSDI", fields[0]) {
		return 0, 0, errors.New("APK process is not live")
	}
	parent, err := strconv.Atoi(fields[1])
	start, startErr := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || startErr != nil || parent <= 0 || start == 0 {
		return 0, 0, errors.New("APK process ancestry is unavailable")
	}
	return parent, start, nil
}

// Kernel procfs and a live process start identity are required. The executable
// magic link is followed deliberately, then its actual inode and bytes are
// compared to independently retained expected evidence by the caller.
func observeAPKNativeProcess(ctx context.Context, pid int) (_ apkNativeProcess, result error) {
	var empty apkNativeProcess
	if ctx == nil || pid <= 1 {
		return empty, errors.New("APK process observation requires a live identity")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	proc, err := os.Open("/proc")
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(proc.Fd()), &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return empty, errors.New("APK process observation requires real procfs")
	}
	process, err := os.OpenRoot(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, process.Close()) }()
	before, err := readBoundedFirewallRemovalProcFile(process, "stat", 8192)
	if err != nil {
		return empty, err
	}
	parent, start, err := parseAPKNativeProcessStat(before, pid)
	if err != nil {
		return empty, err
	}
	file, err := openAPKProcessEvidence(process, "exe")
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return empty, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() <= 0 || info.Size() > maximumAPKExecutionHelperBytes || int64(st.Uid) != int64(os.Geteuid()) || int64(st.Gid) != int64(os.Getegid()) {
		return empty, errors.New("APK process executable is not protected")
	}
	digest, err := hashAPKProcessExecutable(ctx, file, info.Size())
	if err != nil {
		return empty, err
	}
	final, err := file.Stat()
	if err != nil || apkTransitionStat(final.Sys().(*syscall.Stat_t)) != apkTransitionStat(st) {
		return empty, errors.New("APK process executable changed during observation")
	}
	after, err := readBoundedFirewallRemovalProcFile(process, "stat", 8192)
	if err != nil {
		return empty, err
	}
	afterParent, afterStart, err := parseAPKNativeProcessStat(after, pid)
	if err != nil || parent != afterParent || start != afterStart {
		return empty, errors.New("APK process identity changed during observation")
	}
	return apkNativeProcess{pid, parent, start, nativeActivationRuntimeFile{apkTransitionStat(st), digest}}, ctx.Err()
}

// Hash the complete executable with bounded working memory. Process observation
// is repeated along a traced family; retaining a whole executable per read adds
// avoidable allocation pressure to both observer and helper. Length, digest and
// caller-side before/after inode checks remain mandatory. No partial digest is
// returned after cancellation, an I/O failure or a size change.
func hashAPKProcessExecutable(ctx context.Context, reader io.Reader, size int64) (string, error) {
	if ctx == nil || reader == nil || size <= 0 || size > maximumAPKExecutionHelperBytes {
		return "", errors.New("APK executable hashing requires a bounded original image")
	}
	hash := sha256.New()
	buffer := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		remaining := size - total + 1
		chunk := buffer
		if remaining < int64(len(chunk)) {
			chunk = chunk[:remaining]
		}
		n, err := reader.Read(chunk)
		if n < 0 || n > len(chunk) {
			return "", errors.New("APK executable reader returned an invalid length")
		}
		total += int64(n)
		if total > size {
			return "", errors.New("APK process executable length changed")
		}
		if n > 0 {
			_, _ = hash.Write(chunk[:n])
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return "", errors.Join(errors.New("APK process executable read was incomplete"), err)
			}
			if total != size {
				return "", errors.New("APK process executable read was incomplete")
			}
			if err = ctx.Err(); err != nil {
				return "", err
			}
			return hex.EncodeToString(hash.Sum(nil)), nil
		}
		if n == 0 {
			return "", io.ErrNoProgress
		}
	}
}

// APK can unlink the original installed coordinator executable during payload
// replacement. The live process remains bound to its original PID/start and
// inode/bytes. Only the resulting zero-link count and ctime change are allowed,
// and only after replacement; another process or executable is never adopted.
func sameAPKCoordinatorProcess(current, original apkNativeProcess, phase string) bool {
	if current == original {
		return true
	}
	if phase != "post-upgrade" && phase != "post-commit" {
		return false
	}
	if original.Executable.Identity.Links != 1 || current.Executable.Identity.Links != 0 {
		return false
	}
	adjusted := current
	adjusted.Executable.Identity.Links = original.Executable.Identity.Links
	adjusted.Executable.Identity.ChangedSec = original.Executable.Identity.ChangedSec
	adjusted.Executable.Identity.ChangedNS = original.Executable.Identity.ChangedNS
	return adjusted == original
}
