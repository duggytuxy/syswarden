//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Captured by the fresh package script while the manager and sealed archive are live.
type apkManagedInstallWitness struct {
	Boot        string                `json:"boot"`
	Manager     apkNativeProcess      `json:"manager"`
	Coordinator apkNativeProcess      `json:"coordinator"`
	Archive     apkTransitionIdentity `json:"archive"`
	Argument    string                `json:"argument"`
	Directory   apkTransitionIdentity `json:"directory"`
	Alias       apkTransitionIdentity `json:"alias"`
}

func isAPKManagedInstallArgument(path string) bool {
	parent := filepath.Dir(path)
	return filepath.Clean(path) == path && filepath.Base(path) == "exact.apk" &&
		filepath.Dir(parent) == "/var/tmp" && strings.HasPrefix(filepath.Base(parent), "syswarden-update-")
}

func (w *apkManagedInstallWitness) validFor(release apkManagedRelease) bool {
	protectedExecutable := func(image nativeActivationRuntimeFile) bool {
		id := image.Identity
		return id.Mode&syscall.S_IFMT == syscall.S_IFREG && id.Mode&0111 != 0 && id.Mode&0022 == 0 &&
			id.UID == 0 && id.GID == 0 && id.Size > 0 && id.Size <= maximumAPKExecutionHelperBytes &&
			id.Device != 0 && id.Inode != 0 && id.Links > 0 && validSHA256(image.SHA256)
	}
	return w.Manager.PID > 1 && w.Coordinator.PID > 1 && w.Manager.PID != w.Coordinator.PID &&
		w.Manager.ParentPID == w.Coordinator.PID && w.Manager.Start != 0 && w.Coordinator.Start != 0 &&
		protectedExecutable(w.Manager.Executable) && protectedExecutable(w.Coordinator.Executable) &&
		w.Coordinator.Executable.SHA256 == release.CLISHA256 &&
		w.Archive.Mode == syscall.S_IFREG|0400 && w.Archive.Links == 0 && w.Archive.UID == 0 && w.Archive.GID == 0 &&
		w.Archive.Device != 0 && w.Archive.Inode != 0 &&
		w.Alias.Mode == syscall.S_IFLNK|0777 && w.Alias.Links == 1 && w.Alias.UID == 0 && w.Alias.GID == 0 &&
		w.Alias.Device != 0 && w.Alias.Inode != 0 && w.Directory.Mode == syscall.S_IFDIR|0700 &&
		w.Directory.UID == 0 && w.Directory.GID == 0 && w.Directory.Device != 0 && w.Directory.Inode != 0 &&
		isAPKManagedInstallArgument(w.Argument) && debFinishBootPattern.MatchString(w.Boot+"\n")
}

func apkManagedInstallAlias(path string) (directory, alias apkTransitionIdentity, err error) {
	parent := filepath.Dir(path)
	if !isAPKManagedInstallArgument(path) {
		return directory, alias, errors.New("APK archive alias path is outside its private invocation")
	}
	if err := validateSecureTempBase("/var/tmp", 0); err != nil {
		return directory, alias, err
	}
	if err := validateSecureWorkspace(parent, 0); err != nil {
		return directory, alias, err
	}
	p, err := os.Lstat(parent)
	if err != nil {
		return directory, alias, err
	}
	n, err := os.Lstat(path)
	if err != nil {
		return directory, alias, err
	}
	target, err := os.Readlink(path)
	directory, alias = apkTransitionStat(p.Sys().(*syscall.Stat_t)), apkTransitionStat(n.Sys().(*syscall.Stat_t))
	if err != nil || target != "/proc/self/fd/3" || alias.Mode != unix.S_IFLNK|0777 || alias.UID != 0 || alias.GID != 0 || alias.Links != 1 || directory.GID != 0 {
		return directory, alias, errors.Join(errors.New("APK private argument does not name the original inherited descriptor"), err)
	}
	return directory, alias, nil
}

func apkManagedInstallArgs(argument string) []string {
	return []string{"--no-network", "--no-cache", "--repositories-file", "/dev/null", "add", argument}
}

func observeAPKManagedInstallWitness(ctx context.Context) (*apkManagedInstallWitness, error) {
	managerFile, err := os.Lstat("/sbin/apk")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !managerFile.Mode().IsRegular() {
		return nil, errors.Join(errors.New("APK manager path is unsafe"), err)
	}
	for pid, depth := os.Getppid(), 0; pid > 1 && depth < 6; depth++ {
		parent, manager, err := inspectAPKInstallAncestor(pid, managerFile)
		if err != nil {
			return nil, err
		}
		if manager {
			return observeAPKManagedInstallArgument(ctx, pid, parent)
		}
		pid = parent
	}
	return nil, nil
}

func inspectAPKInstallAncestor(pid int, manager os.FileInfo) (_ int, _ bool, result error) {
	process, err := os.OpenRoot(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return 0, false, err
	}
	defer func() { result = errors.Join(result, process.Close()) }()
	raw, err := readBoundedFirewallRemovalProcFile(process, "stat", 8192)
	if err != nil {
		return 0, false, err
	}
	parent, _, err := parseAPKNativeProcessStat(raw, pid)
	if err != nil {
		return 0, false, err
	}
	file, err := openAPKProcessEvidence(process, "exe")
	if err != nil {
		return 0, false, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	info, err := file.Stat()
	return parent, err == nil && os.SameFile(manager, info), err
}

func observeAPKManagedInstallArgument(ctx context.Context, pid, parent int) (_ *apkManagedInstallWitness, result error) {
	dir, err := os.OpenRoot(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, dir.Close()) }()
	raw, err := readBoundedFirewallRemovalProcFile(dir, "cmdline", maximumFirewallRemovalCmdlineSize)
	if err != nil {
		return nil, err
	}
	args, err := parseFirewallRemovalProcessArguments(raw)
	if err != nil {
		return nil, err
	}
	if len(args) != 7 || args[0] != "/sbin/apk" || !slices.Equal(args[1:], apkManagedInstallArgs(args[6])) || !isAPKManagedInstallArgument(args[6]) {
		return nil, nil
	}
	directory, alias, err := apkManagedInstallAlias(args[6])
	if err != nil {
		return nil, err
	}
	manager, err := observeAPKNativeProcess(ctx, pid)
	if err != nil || manager.ParentPID != parent {
		return nil, errors.Join(errors.New("APK manager ancestry changed"), err)
	}
	coordinator, err := observeAPKNativeProcess(ctx, parent)
	if err != nil {
		return nil, err
	}
	archive, err := openAPKProcessEvidence(dir, "fd/3")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, archive.Close()) }()
	info, err := archive.Stat()
	if err != nil {
		return nil, err
	}
	id := apkTransitionStat(info.Sys().(*syscall.Stat_t))
	seals, err := unix.FcntlInt(archive.Fd(), unix.F_GET_SEALS, 0)
	const want = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL | unix.F_SEAL_EXEC
	if err != nil || seals != want || id.Mode != unix.S_IFREG|0400 || id.Links != 0 || id.Size <= 0 || id.Size > maxPackageBytes || id.UID != 0 || id.GID != 0 {
		return nil, errors.Join(errors.New("APK native archive descriptor is not a sealed root-owned image"), err)
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil {
		return nil, err
	}
	again, err := observeAPKNativeProcess(ctx, pid)
	if err != nil || again != manager {
		return nil, errors.Join(errors.New("APK manager generation changed during fresh script"), err)
	}
	return &apkManagedInstallWitness{boot, manager, coordinator, id, args[6], directory, alias}, nil
}
