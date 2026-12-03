//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

const debTerminalTag = "SYSWARDEN_SIGNED_DEB_TERMINAL_V2"
const debTerminalMaxScript = 1 << 20

// The signed shell uses this fixed descriptor order. The first six entries are
// shared ancestors. Only subsequent entries may be staged by the terminal helper.
var debTerminalPaths = [...]string{
	"/", "/etc", "/opt", "/var", "/var/lib", "/var/log",
	"/opt/syswarden", "/opt/syswarden/bin", "/var/log/syswarden", "/etc/syswarden",
	"/etc/syswarden/config", "/etc/syswarden/config/modules", "/etc/syswarden/lists",
	"/etc/syswarden/tls", "/var/lib/syswarden",
}

type debTerminalDirectory struct {
	Path       string                       `json:"path"`
	Present    bool                         `json:"present"`
	Device     uint64                       `json:"device"`
	Inode      uint64                       `json:"inode"`
	Mode       uint32                       `json:"mode"`
	Generation config.APKHookFileGeneration `json:"generation"`
}

// Capture each original, including explicit absence, in the signed-prerm seal.
// A recreated object at the same path cannot inherit this removal authority.
type debTerminalDirectories [len(debTerminalPaths)]debTerminalDirectory

func closeDebTerminalFiles(files []*os.File) error {
	var result error
	for _, file := range files {
		if file != nil {
			result = errors.Join(result, file.Close())
		}
	}
	return result
}

func observeDebTerminalDirectories(expected *debTerminalDirectories) (debTerminalDirectories, []*os.File, error) {
	var result debTerminalDirectories
	files := make([]*os.File, 0, len(result))
	fail := func(err error) (debTerminalDirectories, []*os.File, error) {
		return debTerminalDirectories{}, nil, errors.Join(err, closeDebTerminalFiles(files))
	}
	for index, path := range debTerminalPaths {
		entry := debTerminalDirectory{Path: path}
		dir, err := openExistingPinnedServiceDirectory(path)
		if err != nil {
			// The separately recorded shared-parent policy may legitimately
			// retire /opt. A missing /var/log is also safe with no product log.
			if path == "/" || path == "/etc" || path == "/var" || path == "/var/lib" || !errors.Is(err, os.ErrNotExist) {
				return fail(err)
			}
			files = append(files, nil)
		} else {
			// Transfer the existing file reference. The independent os.Root is
			// needed only for the helper's original name checks.
			files = append(files, dir.file)
			if err := dir.root.Close(); err != nil {
				return fail(err)
			}
			info, err := dir.file.Stat()
			if err != nil {
				return fail(err)
			}
			st := info.Sys().(*syscall.Stat_t)
			if st.Uid != 0 || st.Gid != 0 || st.Mode&0022 != 0 {
				return fail(fmt.Errorf("untrusted Debian terminal directory %s", path))
			}
			generation, err := config.ObserveAPKHookFileGeneration(dir.file)
			if err != nil {
				return fail(err)
			}
			entry.Present, entry.Device, entry.Inode, entry.Mode, entry.Generation = true, st.Dev, st.Ino, st.Mode, generation
		}
		if expected != nil {
			approved := expected[index]
			if approved.Path != path || (entry.Present && approved != entry) {
				return fail(fmt.Errorf("Debian terminal directory differs from its original at %s", path))
			}
		}
		result[index] = entry
	}
	// Recheck all names together. Refuse an intermediate symlink or a changed
	// ancestor even when its final directory has the expected identity.
	for index, entry := range result {
		info, err := os.Lstat(entry.Path)
		if !entry.Present && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !entry.Present {
			return fail(errors.Join(errors.New("Debian terminal directory changed"), err))
		}
		held, err := files[index].Stat()
		if err != nil || !os.SameFile(held, info) {
			return fail(errors.Join(errors.New("Debian terminal directory name changed"), err))
		}
	}
	return result, files, nil
}

func captureDebianRemovalTerminalDirectories() (debTerminalDirectories, error) {
	original, files, err := observeDebTerminalDirectories(nil)
	if err := errors.Join(err, closeDebTerminalFiles(files)); err != nil {
		return debTerminalDirectories{}, err
	}
	return original, nil
}

func extractDebianSignedTerminal(original *os.File, digest string) ([]byte, error) {
	if original == nil || !validSHA256(digest) {
		return nil, errors.New("missing original Debian prerm identity")
	}
	info, err := original.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > debTerminalMaxScript {
		return nil, errors.New("invalid retained Debian prerm size or type")
	}
	data, err := io.ReadAll(io.NewSectionReader(original, 0, info.Size()+1))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if int64(len(data)) != info.Size() || hex.EncodeToString(sum[:]) != digest {
		return nil, errors.New("retained Debian prerm differs from authenticated control member")
	}
	_, script, err := parseDebianSignedTerminal(data)
	return script, err
}

// The archive reader and the executing finisher must agree on both sides of
// the dormant shell frame. Both slices refer to the authenticated input.
func parseDebianSignedTerminal(data []byte) (prefix, script []byte, err error) {
	begin := []byte("\nexit $?\n: <<'" + debTerminalTag + "'\n")
	end := []byte("\n" + debTerminalTag + "\n")
	if len(data) > debTerminalMaxScript || bytes.Count(data, []byte(debTerminalTag)) != 2 || !bytes.HasPrefix(data, []byte("#!/bin/sh\n")) || !bytes.HasSuffix(data, end) || bytes.IndexByte(data, 0) != -1 {
		return nil, nil, errors.New("Debian prerm has no canonical signed terminal block")
	}
	prefix, script, ok := bytes.Cut(data[:len(data)-len(end)], begin)
	if !ok || !bytes.HasPrefix(script, []byte("#!/bin/sh\n")) {
		return nil, nil, errors.New("invalid signed Debian terminal body")
	}
	return prefix, script, nil
}

// A second open description must observe the complete OFD write lock. The
// supplied description itself must see no conflict, proving it owns that lock.
func attestDebTerminalLease(lease *os.File) (result error) {
	if lease == nil {
		return errors.New("absent Debian terminal backend lease")
	}
	probe, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", lease.Fd()), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, probe.Close()) }()
	for _, file := range []*os.File{probe, lease} {
		lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
		if err := unix.FcntlFlock(file.Fd(), unix.F_OFD_GETLK, &lock); err != nil {
			return err
		}
		if file == probe && (lock.Type != unix.F_WRLCK || lock.Pid != -1 || lock.Start != 0 || lock.Len != 0) || file == lease && lock.Type != unix.F_UNLCK {
			return errors.New("original Debian terminal backend exclusion is absent")
		}
	}
	return nil
}

// Only the private issuer calls this under its original backend lease after
// authenticating the archive, native process, transaction and spent/live seal.
func runDebianSignedRemovalTerminal(ctx context.Context, original *os.File, prermSHA256 string, lease, barrier *os.File, verifyOnly bool, transaction *os.File, directories debTerminalDirectories, history *debHistoryPlan) (result error) {
	if runtime.GOARCH != "amd64" || ctx == nil || barrier == nil || transaction == nil {
		return errors.New("incomplete Debian terminal custody")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	script, err := extractDebianSignedTerminal(original, prermSHA256)
	if err != nil {
		return err
	}
	if err := attestDebTerminalLease(lease); err != nil {
		return err
	}
	dirInfo, err := transaction.Stat()
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0700 || dirInfo.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.Join(errors.New("untrusted Debian terminal transaction directory"), err)
	}
	_, held, err := observeDebTerminalDirectories(&directories)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeDebTerminalFiles(held)) }()
	fd, err := unix.MemfdCreate("syswarden-deb-signed-terminal", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return err
	}
	program := os.NewFile(uintptr(fd), "signed-debian-terminal")
	defer func() { result = errors.Join(result, program.Close()) }()
	if _, err := program.Write(script); err != nil {
		return err
	}
	const seals = unix.F_SEAL_SEAL | unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_EXEC
	if _, err := unix.FcntlInt(program.Fd(), unix.F_ADD_SEALS, seals); err != nil {
		return err
	}
	got, err := unix.FcntlInt(program.Fd(), unix.F_GET_SEALS, 0)
	if err != nil || got != seals {
		return errors.Join(errors.New("Debian terminal code is not immutable"), err)
	}
	action := "apply"
	if verifyOnly {
		action = "verify"
	}
	var retained []*os.File
	if history != nil {
		if apkTransitionDigest(script) != debHistoricalTerminalSHA256 {
			return errors.New("signed terminal does not support historical retention")
		}
		defer func() { result = errors.Join(result, closeDebTerminalFiles(retained)) }()
		for _, i := range []int{7, 2, 3} {
			path := debHistoricalPath(i)
			parent, err := openExistingPinnedServiceDirectory(filepath.Dir(path))
			if err != nil {
				return err
			}
			f, err := debHistoryFileAt(parent, filepath.Base(path), history.Files[i])
			if f != nil {
				retained = append(retained, f)
			}
			if err = errors.Join(err, closeAPKExecutionDirectory(parent)); err != nil {
				return err
			}
		}
		action += "-historical"
	}
	cmd := exec.Command("/bin/sh", "/proc/self/fd/3", action)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{program, lease, barrier, transaction}
	for _, f := range held {
		if f == nil {
			// Keep each absent slot reserved with a non-directory.
			f = program
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, f)
	}
	if history != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, retained...)
		cmd.Env = append(cmd.Env, "SYSWARDEN_DEB_FLAT_SHA256="+history.Files[7].SHA256, "SYSWARDEN_DEB_NETWORK_SHA256="+history.Files[2].SHA256, "SYSWARDEN_DEB_SECURITY_SHA256="+history.Files[3].SHA256)
	}
	// The child and its synchronous helpers inherit the same OFD lease. Do
	// not asynchronously cancel this shell and release the parent's lease
	// while a descendant is working on an original directory.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := errors.Join(cmd.Run(), attestDebTerminalLease(lease)); err != nil {
		return err
	}
	if history != nil {
		return history.retained()
	}
	return nil
}
