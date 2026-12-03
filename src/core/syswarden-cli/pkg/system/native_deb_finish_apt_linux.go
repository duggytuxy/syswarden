//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// The force-depends and no-triggers arguments belong only to the observed
// single-package APT backend. An independent caller cannot borrow them.
func attestNativeDEBFinishInvocation(ctx context.Context, manager apkNativeProcess, argv []string) (string, string, error) {
	name, action, err := nativeDEBFinishSelection(argv)
	if err != nil || len(argv) == 3 {
		return name, action, err
	}
	parent, err := observeAPKNativeProcess(ctx, manager.ParentPID)
	if err != nil {
		return "", "", err
	}
	frontend, err := os.OpenRoot("/proc/" + strconv.Itoa(parent.PID))
	if err != nil {
		return "", "", err
	}
	defer frontend.Close()
	image, err := frontend.Readlink("exe")
	if err != nil || image != "/usr/bin/apt" && image != "/usr/bin/apt-get" {
		return "", "", errors.Join(errors.New("dpkg requires its original APT frontend"), err)
	}
	if err := validateResolvedFirewallExecutable(image); err != nil {
		return "", "", err
	}
	expected, err := os.Stat(image)
	if err != nil || apkTransitionStat(expected.Sys().(*syscall.Stat_t)) != parent.Executable.Identity {
		return "", "", errors.Join(errors.New("APT frontend executable changed"), err)
	}
	raw, err := readBoundedFirewallRemovalProcFile(frontend, "cmdline", maximumFirewallRemovalCmdlineSize)
	if err != nil {
		return "", "", err
	}
	arguments, err := parseFirewallRemovalProcessArguments(raw)
	if err != nil {
		return "", "", err
	}
	if err := nativeDEBFinishAPTRemoval(arguments, image, name, action); err != nil {
		return "", "", err
	}
	backend, err := os.OpenRoot("/proc/" + strconv.Itoa(manager.PID))
	if err != nil {
		return "", "", err
	}
	defer backend.Close()
	if err := attestNativeDEBStatusPipe(frontend, backend, argv[2]); err != nil {
		return "", "", err
	}
	observed, err := observeAPKNativeProcess(ctx, manager.PID)
	if err != nil || observed != manager {
		return "", "", errors.Join(errors.New("dpkg changed during APT frontend observation"), err)
	}
	confirmed, err := observeAPKNativeProcess(ctx, parent.PID)
	if err != nil || confirmed != parent {
		return "", "", errors.Join(errors.New("APT frontend changed during dpkg observation"), err)
	}
	current, err := readBoundedFirewallRemovalProcFile(frontend, "cmdline", maximumFirewallRemovalCmdlineSize)
	if err != nil || !bytes.Equal(current, raw) {
		return "", "", errors.Join(errors.New("APT frontend request changed"), err)
	}
	return name, action, nil
}

func attestNativeDEBStatusPipe(frontend, backend *os.Root, fd string) error {
	target, err := backend.Readlink("fd/" + fd)
	if err != nil || !strings.HasPrefix(target, "pipe:[") || !strings.HasSuffix(target, "]") {
		return errors.Join(errors.New("dpkg status descriptor is not a pipe"), err)
	}
	if err := nativeDEBFinishFDMode(backend, fd, syscall.O_WRONLY); err != nil {
		return err
	}
	directory, err := frontend.Open("fd")
	if err != nil {
		return err
	}
	defer directory.Close()
	entries, err := directory.Readdirnames(4097)
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 4096 {
		return errors.Join(errors.New("APT descriptor inventory is unavailable or excessive"), err)
	}
	reader := ""
	for _, entry := range entries {
		end, err := frontend.Readlink("fd/" + entry)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if end == target {
			if reader != "" {
				return errors.New("APT status pipe has multiple frontend descriptors")
			}
			reader = entry
		}
	}
	if reader == "" {
		return errors.New("APT frontend does not hold the dpkg status reader")
	}
	if err := nativeDEBFinishFDMode(frontend, reader, syscall.O_RDONLY); err != nil {
		return err
	}
	current, err := frontend.Readlink("fd/" + reader)
	if err != nil || current != target {
		return errors.Join(errors.New("APT status reader changed"), err)
	}
	current, err = backend.Readlink("fd/" + fd)
	if err != nil || current != target {
		return errors.Join(errors.New("dpkg status writer changed"), err)
	}
	return nil
}

func nativeDEBFinishFDMode(process *os.Root, fd string, mode uint64) error {
	raw, err := readBoundedFirewallRemovalProcFile(process, "fdinfo/"+fd, 4096)
	if err != nil {
		return err
	}
	matches := 0
	for line := range strings.SplitSeq(string(raw), "\n") {
		value, ok := strings.CutPrefix(line, "flags:\t")
		if !ok {
			continue
		}
		flags, err := strconv.ParseUint(value, 8, 64)
		if err != nil || flags&syscall.O_ACCMODE != mode || flags&unix.O_PATH != 0 {
			return errors.New("native APT status descriptor has unexpected access")
		}
		matches++
	}
	if matches != 1 {
		return errors.New("native APT status descriptor flags are ambiguous")
	}
	return nil
}
