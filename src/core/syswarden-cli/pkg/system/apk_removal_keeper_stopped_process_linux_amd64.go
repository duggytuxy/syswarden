//go:build linux && amd64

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

// This scoped check is reachable only through the original keeper's claimed
// launch and credential-authenticated stopped-task offer. Generic live-process
// observers keep rejecting stopped processes; saved process data gains nothing.
func (c *apkRemovalKeeperStoppedLock) checkStoppedNative(ctx context.Context) (result error) {
	if c == nil || !c.hasOriginalClaim() || c.nativeHandle == nil || c.offer.Native.ParentPID != c.launch.supervisor.PID || c.offer.Native.Executable != c.launch.nativeIdentity || ctx == nil {
		return errors.New("APK stopped native observation lacks its original claimed keeper launch")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	checkHandle := func() error {
		pid, _, err := apkRemovalFamilyPidfdTarget(int(c.nativeHandle.Fd()))
		if err != nil || pid != c.offer.Native.PID {
			return errors.Join(errors.New("APK stopped native pidfd target differs"), err)
		}
		exited, err := apkRemovalLockOwnerExited(ctx, c.nativeHandle)
		if err != nil || exited {
			return errors.Join(errors.New("APK stopped native original process has exited"), err)
		}
		return nil
	}
	if err := checkHandle(); err != nil {
		return err
	}
	if err := checkAPKRemovalProcessRepositories(ctx, c.offer.Native.PID, int(c.nativeHandle.Fd()), c.offer.Repositories); err != nil {
		return err
	}
	before, err := c.readStoppedTask()
	if err != nil {
		return err
	}
	tracer, err := readAPKRemovalFamilyTask(c.offer.Tracer)
	if err != nil || tracer.TID != c.offer.Tracer || tracer.TGID != c.launch.supervisor.PID || tracer.State == "Z" || tracer.State == "X" {
		return errors.Join(errors.New("APK stopped native tracer is not an original supervisor thread"), err)
	}
	arguments, err := apkRemovalStoppedNativeArguments(c.launch.selected.PackageName)
	if err != nil {
		return err
	}
	wantArguments := []byte(strings.Join(arguments, "\x00") + "\x00")
	command, err := readAPKRemovalKeeperStopProc(c.offer.Native.PID, "cmdline", 4096)
	if err != nil || !bytes.Equal(command, wantArguments) {
		return errors.Join(errors.New("APK stopped native argv differs from its exact prospective profile"), err)
	}
	tasks, err := readAPKRemovalFamilyTasks(c.offer.Native.PID)
	if err != nil || len(tasks) != 1 || tasks[0] != c.offer.Native.PID {
		return errors.Join(errors.New("APK stopped native has unexpected threads"), err)
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	anchor, err := proc.Open(strconv.Itoa(c.offer.Native.PID))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, anchor.Close()) }()
	procMount, err := activationCronieRootMount(proc)
	if err != nil {
		return err
	}
	if err := checkActivationCronieFileMount(anchor, procMount); err != nil {
		return err
	}
	if err := checkActivationCronieProcLink(anchor, "exe", procMount); err != nil {
		return err
	}
	fd, err := unix.Openat(int(anchor.Fd()), "exe", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "apk-stopped-original-native-image")
	defer func() { result = errors.Join(result, file.Close()) }()
	if err := attestAPKRemovalChildExecutable(file, c.launch.nativeIdentity); err != nil {
		return err
	}
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	var named unix.Stat_t
	if err := unix.Fstatat(int(anchor.Fd()), "exe", &named, 0); err != nil || !activationCroniePIDFileIdentity(named, opened.Sys().(*syscall.Stat_t)) {
		return errors.Join(errors.New("APK stopped native executable name changed"), err)
	}
	after, err := c.readStoppedTask()
	if err != nil || after != before {
		return errors.Join(errors.New("APK stopped native task changed during observation"), err)
	}
	command, err = readAPKRemovalKeeperStopProc(c.offer.Native.PID, "cmdline", 4096)
	if err != nil || !bytes.Equal(command, wantArguments) {
		return errors.Join(errors.New("APK stopped native argv changed during observation"), err)
	}
	if err := checkHandle(); err != nil {
		return err
	}
	return checkAPKRemovalProcessRepositories(ctx, c.offer.Native.PID, int(c.nativeHandle.Fd()), c.offer.Repositories)
}

func (c *apkRemovalKeeperStoppedLock) readStoppedTask() (apkRemovalFamilyStatus, error) {
	var empty apkRemovalFamilyStatus
	stat, err := readAPKRemovalKeeperStopProc(c.offer.Native.PID, "stat", 8192)
	if err != nil {
		return empty, err
	}
	status, err := readAPKRemovalKeeperStopProc(c.offer.Native.PID, "status", 65536)
	if err != nil {
		return empty, err
	}
	return parseAPKRemovalKeeperStoppedTask(stat, status, c.offer.Native, c.offer.Tracer)
}

// Parsing is data validation only. It cannot create a launch or stop owner.
func parseAPKRemovalKeeperStoppedTask(stat, status []byte, native apkNativeProcess, tracer int) (apkRemovalFamilyStatus, error) {
	var value apkRemovalFamilyStatus
	text := string(stat)
	end := strings.LastIndex(text, ") ")
	if native.PID <= 1 || native.ParentPID <= 1 || native.Start == 0 || tracer <= 1 || len(stat) == 0 || len(stat) > 8192 || end < 0 || !strings.HasPrefix(text, strconv.Itoa(native.PID)+" (") || stat[len(stat)-1] != '\n' || bytes.ContainsAny(stat, "\r\x00") {
		return value, errors.New("APK stopped native stat is malformed")
	}
	fields := strings.Fields(text[end+2:])
	if len(fields) < 20 || fields[0] != "t" {
		return value, errors.New("APK native is not in its original ptrace stop")
	}
	value.TID, value.State = native.PID, fields[0]
	for index, target := range map[int]*int{1: &value.Parent, 2: &value.Group, 3: &value.Session} {
		n, err := strconv.Atoi(fields[index])
		if err != nil || n <= 0 || strconv.Itoa(n) != fields[index] {
			return value, errors.New("APK stopped native ancestry is not canonical")
		}
		*target = n
	}
	var err error
	value.Start, err = strconv.ParseUint(fields[19], 10, 64)
	if err != nil || strconv.FormatUint(value.Start, 10) != fields[19] || value.Start != native.Start || value.Parent != native.ParentPID {
		return value, errors.New("APK stopped native generation or parent differs")
	}
	if len(status) == 0 || len(status) > 65536 || status[len(status)-1] != '\n' || bytes.ContainsAny(status, "\r\x00") {
		return value, errors.New("APK stopped native status is malformed")
	}
	wanted := map[string]*int{"Tgid:": &value.TGID, "TracerPid:": &value.Tracer, "NoNewPrivs:": &value.NoNewPrivs, "Seccomp:": &value.Seccomp, "Seccomp_filters:": &value.Filters}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(status), "\n") {
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		target, wantedField := wanted[parts[0]]
		if !wantedField {
			continue
		}
		if len(parts) != 2 || seen[parts[0]] {
			return value, errors.New("APK stopped native status is repeated or malformed")
		}
		seen[parts[0]] = true
		*target, err = strconv.Atoi(parts[1])
		if err != nil || strconv.Itoa(*target) != parts[1] {
			return value, errors.New("APK stopped native status is not canonical")
		}
	}
	if len(seen) != len(wanted) || value.TGID != native.PID || value.Tracer != tracer || value.NoNewPrivs != 1 || value.Seccomp != 2 || value.Filters != 1 {
		return value, errors.New("APK stopped native original tracer or inherited containment differs")
	}
	return value, nil
}

// Bind each opened process leaf to the original kernel procfs mount and exact
// named inode before and after reading. No synthetic filesystem root is accepted.
func readAPKRemovalKeeperStopProc(pid int, name string, maximum int64) (raw []byte, result error) {
	valid := name == "stat" && maximum == 8192 || name == "status" && maximum == 65536 || name == "cmdline" && maximum == 4096
	if name == "mountinfo" {
		valid = pid == os.Getpid() && maximum == removalMountInfoLimit
	}
	if strings.HasPrefix(name, "fdinfo/") && maximum == 4096 {
		number := strings.TrimPrefix(name, "fdinfo/")
		fd, err := strconv.ParseUint(number, 10, 31)
		valid = err == nil && fd >= 3 && fd <= 255 && strconv.FormatUint(fd, 10) == number
	}
	if pid <= 1 || !valid {
		return nil, errors.New("APK stopped native proc request exceeds its fixed source bounds")
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	mount, err := activationCronieRootMount(proc)
	if err != nil {
		return nil, err
	}
	rootAnchor, err := proc.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, rootAnchor.Close()) }()
	process, err := proc.OpenRoot(strconv.Itoa(pid))
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, process.Close()) }()
	anchor, err := process.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, anchor.Close()) }()
	if err := checkActivationCronieProcDirectory(rootAnchor, strconv.Itoa(pid), anchor, mount); err != nil {
		return nil, err
	}
	file, err := process.OpenFile(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return nil, errors.Join(errors.New("APK stopped native proc input is not a kernel regular leaf"), err)
	}
	if err := checkActivationCronieFileMount(file, mount); err != nil {
		return nil, err
	}
	raw, err = io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		return nil, errors.Join(errors.New("APK stopped native proc input exceeds its bound"), err)
	}
	current, err := process.OpenFile(name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, current.Close()) }()
	after, err := current.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.Join(errors.New("APK stopped native proc leaf changed during reading"), err)
	}
	if err := errors.Join(checkActivationCronieFileMount(file, mount), checkActivationCronieFileMount(current, mount), checkActivationCronieProcDirectory(rootAnchor, strconv.Itoa(pid), anchor, mount)); err != nil {
		return nil, err
	}
	return raw, nil
}

// Only the original stopped keeper can duplicate this native pidfd. The copy
// remains the same kernel process handle; it cannot be substituted with another
// numeric PID or treated as live first-hook authority before advancement.
func (c *apkRemovalKeeperStoppedLock) duplicateStoppedNativeHandle(ctx context.Context) (copy *os.File, result error) {
	if c == nil || ctx == nil {
		return nil, errors.New("APK stopped native handle transfer lacks original custody")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK stopped native handle transfer requires a finite original context")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasOriginalClaim() || c.advanced || c.failed || c.closed || !c.nativeBound || c.nativeHandle == nil || c.nativeHandle.Fd() > 1<<31-1 {
		return nil, errors.New("APK stopped native handle transfer has lost its original stop")
	}
	if err := c.checkStoppedNative(ctx); err != nil {
		return nil, err
	}
	fd, err := unix.FcntlInt(c.nativeHandle.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	duplicate := os.NewFile(uintptr(fd), "apk-first-hook-original-stopped-native")
	defer func() {
		if result != nil {
			result = errors.Join(result, duplicate.Close())
			copy = nil
		}
	}()
	checkDuplicate := func() error {
		target, _, err := apkRemovalFamilyPidfdTarget(fd)
		if err != nil || target != c.offer.Native.PID {
			return errors.Join(errors.New("APK stopped native duplicate target differs"), err)
		}
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || flags != unix.FD_CLOEXEC {
			return errors.Join(errors.New("APK stopped native duplicate is not close-on-exec"), err)
		}
		exited, err := apkRemovalLockOwnerExited(ctx, duplicate)
		if err != nil || exited {
			return errors.Join(errors.New("APK stopped native duplicate is no longer original live custody"), err)
		}
		return ctx.Err()
	}
	if err := checkDuplicate(); err != nil {
		return nil, err
	}
	if err := c.checkStoppedNative(ctx); err != nil {
		return nil, err
	}
	return duplicate, checkDuplicate()
}
