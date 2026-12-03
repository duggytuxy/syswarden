//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type apkRemovalOutputObservation struct {
	Native apkNativeProcess      `json:"native"`
	Output apkTransitionIdentity `json:"output"`
	SHA256 string                `json:"sha256"`
}

// Read the complete output from an independently retained read-only descriptor
// while binding it to the exact live native process, argv and stdout inode.
// The caller must hold the native pre-commit barrier. This point-in-time check
// neither supplies that barrier nor excludes future writers. It does not
// authenticate APK's version, interpret its plan or authorize any mutation.
func observeAPKRemovalOutput(ctx context.Context, retained *os.File, native apkNativeProcess, selected string) (_ apkRemovalOutputObservation, _ []byte, result error) {
	var empty apkRemovalOutputObservation
	if ctx == nil || retained == nil || native.PID <= 1 || native.Start == 0 || !validSHA256(native.Executable.SHA256) || (selected != "syswarden" && selected != "syswarden-base") {
		return empty, nil, errors.New("APK removal output requires independent descriptor and process bindings")
	}
	if err := ctx.Err(); err != nil {
		return empty, nil, err
	}
	flags, err := unix.FcntlInt(retained.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_PATH != 0 {
		return empty, nil, errors.Join(errors.New("APK removal output descriptor must be readable and read-only"), err)
	}
	identity := func(file *os.File) (apkTransitionIdentity, error) {
		info, err := file.Stat()
		if err != nil {
			return apkTransitionIdentity{}, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Mode != syscall.S_IFREG|0600 || int64(st.Uid) != int64(os.Geteuid()) || int64(st.Gid) != int64(os.Getegid()) || st.Nlink != 1 || st.Size <= 0 || st.Size > 1<<20 {
			return apkTransitionIdentity{}, errors.New("APK removal output is not a bounded protected regular file")
		}
		return apkTransitionStat(st), nil
	}
	expected, err := identity(retained)
	if err != nil {
		return empty, nil, err
	}
	process, err := os.OpenRoot(fmt.Sprintf("/proc/%d", native.PID))
	if err != nil {
		return empty, nil, err
	}
	defer func() { result = errors.Join(result, process.Close()) }()
	arguments, err := apkRemovalNativeArguments(selected)
	if err != nil {
		return empty, nil, err
	}
	wantArgs := []byte(strings.Join(append(arguments, ""), "\x00"))
	checkProcess := func() error {
		current, err := observeAPKNativeProcess(ctx, native.PID)
		if err != nil || current != native {
			return errors.Join(errors.New("APK removal output process changed"), err)
		}
		args, err := readBoundedFirewallRemovalProcFile(process, "cmdline", 4096)
		if err != nil || !bytes.Equal(args, wantArgs) {
			return errors.Join(errors.New("APK removal output command is not the bound interactive removal"), err)
		}
		return ctx.Err()
	}
	if err := checkProcess(); err != nil {
		return empty, nil, err
	}
	// Follow only the real kernel descriptor of the independently bound process.
	// Nonblocking open does not wait for a FIFO peer; metadata rejects substitutes;
	// the target must then match the retained regular inode in every field.
	openOutput := func() (*os.File, error) {
		return os.OpenFile(fmt.Sprintf("/proc/%d/fd/1", native.PID), os.O_RDONLY|unix.O_NONBLOCK, 0) // #nosec G304 -- Positive independently authenticated PID; protected retained inode checked before reading.
	}
	output, err := openOutput()
	if err != nil {
		return empty, nil, err
	}
	defer func() { result = errors.Join(result, output.Close()) }()
	observed, err := identity(output)
	if err != nil || observed != expected {
		return empty, nil, errors.Join(errors.New("APK removal stdout differs from the retained inode"), err)
	}
	read := func(file *os.File) ([]byte, error) {
		return io.ReadAll(io.NewSectionReader(file, 0, expected.Size+1))
	}
	data, err := read(output)
	if err != nil || int64(len(data)) != expected.Size {
		return empty, nil, errors.Join(errors.New("APK removal live output read was incomplete"), err)
	}
	retainedData, err := read(retained)
	if err != nil || !bytes.Equal(data, retainedData) {
		return empty, nil, errors.Join(errors.New("APK removal output changed between descriptor reads"), err)
	}
	if err := checkProcess(); err != nil {
		return empty, nil, err
	}
	// Reopen fd 1 so a late dup2 cannot be hidden by the first retained open.
	finalOutput, err := openOutput()
	if err != nil {
		return empty, nil, err
	}
	defer func() { result = errors.Join(result, finalOutput.Close()) }()
	for _, file := range []*os.File{retained, output, finalOutput} {
		current, err := identity(file)
		if err != nil || current != expected {
			return empty, nil, errors.Join(errors.New("APK removal output identity changed during observation"), err)
		}
	}
	return apkRemovalOutputObservation{native, expected, apkTransitionDigest(data)}, data, ctx.Err()
}
