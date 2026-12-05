//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkRemovalFirstHookGateArgument = apkTransitionGateDirectory + "/" + apkRemovalGateName

// The interpreter receives APK's literal root-relative script argument. The
// supervisor and the signed helper independently check where that name resolves.
func checkAPKRemovalFirstHookGate(ctx context.Context, helperPID, supervisorPID int, plan *apkRemovalBarrierPlan) (result error) {
	if ctx == nil || ctx.Err() != nil || helperPID <= 1 || supervisorPID <= 1 || plan == nil || plan.Supervisor.PID != supervisorPID || len(plan.Hooks.Entries) == 0 || plan.Hooks.Entries[0].Path != "." {
		return errors.New("APK first-hook gate lacks its original root and supervisor")
	}
	gate := plan.Gate
	content, err := apkRemovalFirstHookGateBytes(supervisorPID)
	if err != nil || gate.Path != apkRemovalFirstHookGateArgument || gate.Absent || gate.LinkTarget != "" || gate.Identity.Mode != unix.S_IFREG|0755 || gate.Identity.UID != 0 || gate.Identity.GID != 0 || gate.Identity.Links != 1 || gate.Identity.Size != int64(len(content)) || !bytes.Equal(content, gate.Content) {
		return errors.Join(errors.New("APK first-hook relative gate lacks the original published interpreter"), err)
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	mount, err := activationCronieRootMount(proc)
	if err != nil {
		return err
	}
	anchor, err := proc.Open(".")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, anchor.Close()) }()
	// Pin these kernel magic-link targets through their actual procfs mount.
	openDirectory := func(pid int, name string) (file *os.File, result error) {
		pidName := strconv.Itoa(pid)
		process, err := openAPKRemovalFirstHookProcDirectory(anchor, pidName, mount)
		if err != nil {
			return nil, err
		}
		defer func() {
			if err := process.Close(); err != nil {
				result = errors.Join(result, err)
				if file != nil {
					result = errors.Join(result, file.Close())
					file = nil
				}
			}
		}()
		if err := checkActivationCronieProcLink(process, name, mount); err != nil {
			return nil, err
		}
		fd, err := unix.Openat(int(process.Fd()), name, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		target := os.NewFile(uintptr(fd), "apk-first-hook-"+name)
		if err := errors.Join(checkActivationCronieProcLink(process, name, mount), checkActivationCronieProcDirectory(anchor, pidName, process, mount)); err != nil {
			return nil, errors.Join(err, target.Close())
		}
		return target, nil
	}
	root, err := openDirectory(supervisorPID, "root")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	original, err := root.Stat()
	if err != nil || apkTransitionStat(original.Sys().(*syscall.Stat_t)) != plan.Hooks.Entries[0].Identity {
		return errors.Join(errors.New("APK first-hook supervisor filesystem root differs from the published inventory"), err)
	}
	rootMount, err := openRCWireGuardMutexMount(root)
	if err != nil {
		return err
	}
	for _, name := range []string{"root", "cwd"} {
		dir, err := openDirectory(helperPID, name)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, dir.Close()) }()
		info, statErr := dir.Stat()
		observedMount, mountErr := openRCWireGuardMutexMount(dir)
		if statErr != nil || mountErr != nil || !os.SameFile(original, info) || observedMount != rootMount {
			return errors.Join(errors.New("APK first-hook filesystem root or working directory differs from the original supervisor root"), statErr, mountErr)
		}
		if name == "cwd" {
			if err := checkAPKRemovalRelativeGateFile(dir, gate); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func checkAPKRemovalRelativeGateFile(cwd *os.File, gate apkTransitionHostEntry) (result error) {
	how := &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS}
	fd, err := unix.Openat2(int(cwd.Fd()), apkRemovalFirstHookGateArgument, how)
	if err != nil {
		return errors.Join(errors.New("APK first-hook relative gate cannot be opened from the original working directory"), err)
	}
	file := os.NewFile(uintptr(fd), "apk-first-hook-resolved-gate")
	defer func() { result = errors.Join(result, file.Close()) }()
	before, err := file.Stat()
	if err != nil || apkTransitionStat(before.Sys().(*syscall.Stat_t)) != gate.Identity {
		return errors.Join(errors.New("APK first-hook relative gate differs from the original published inode"), err)
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(len(gate.Content))+1))
	if err != nil || !bytes.Equal(raw, gate.Content) {
		return errors.Join(errors.New("APK first-hook relative gate differs from the original published bytes"), err)
	}
	// Re-open the literal name through the same anchored, symlink-free walk.
	// A still-open original inode alone would hide a replaced directory entry.
	how.Flags = unix.O_PATH | unix.O_CLOEXEC
	named, err := unix.Openat2(int(cwd.Fd()), apkRemovalFirstHookGateArgument, how)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unix.Close(named)) }()
	var current syscall.Stat_t
	err = syscall.Fstat(named, &current)
	after, statErr := file.Stat()
	if err != nil || statErr != nil || apkTransitionStat(&current) != gate.Identity || apkTransitionStat(after.Sys().(*syscall.Stat_t)) != gate.Identity {
		return errors.Join(errors.New("APK first-hook relative gate changed during observation"), err, statErr)
	}
	return nil
}
