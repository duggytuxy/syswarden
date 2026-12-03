//go:build linux && amd64

package system

import (
	"errors"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func openAPKRemovalFamilyProc() (root *os.Root, result error) {
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, proc.Close())
		}
	}()
	anchor, err := proc.Open(".")
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	statErr := unix.Fstatfs(int(anchor.Fd()), &fs)
	closeErr := anchor.Close()
	if statErr != nil || closeErr != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, errors.Join(errors.New("APK family requires kernel procfs"), statErr, closeErr)
	}
	return proc, nil
}

// Pin the named directory itself before using it as the parent of a procfs
// lookup. A genuine /proc root alone does not identify a nested mount.
func openAPKRemovalFirstHookProcDirectory(parent *os.File, name string, mount uint64) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	directory := os.NewFile(uintptr(fd), name)
	if err := checkActivationCronieProcDirectory(parent, name, directory, mount); err != nil {
		return nil, errors.Join(err, directory.Close())
	}
	return directory, nil
}

func readAPKRemovalFamilyProc(tid int, name string, limit int64) (raw []byte, result error) {
	if tid <= 1 || name != "stat" && name != "status" {
		return nil, errors.New("APK family process input is invalid")
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	return readBoundedFirewallRemovalProcFile(proc, strconv.Itoa(tid)+"/"+name, limit)
}

func readAPKRemovalFamilyTasks(group int) (tasks []int, result error) {
	if group <= 1 {
		return nil, errors.New("APK family thread group is invalid")
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	f, err := proc.Open(strconv.Itoa(group) + "/task")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, f.Close()) }()
	names, err := f.Readdirnames(129)
	if err != nil && !errors.Is(err, io.EOF) || len(names) == 0 || len(names) > 128 {
		return nil, errors.Join(errors.New("APK family thread inventory exceeds its bound"), err)
	}
	for _, name := range names {
		tid, e := strconv.Atoi(name)
		if e != nil || tid <= 1 || strconv.Itoa(tid) != name {
			return nil, errors.New("APK family thread inventory is ambiguous")
		}
		tasks = append(tasks, tid)
	}
	sort.Ints(tasks)
	return tasks, nil
}

func apkRemovalFamilyPidfdTarget(fd int) (pid int, raw string, result error) {
	if fd < 0 {
		return 0, "", errors.New("APK family original process handle is absent")
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return 0, "", err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	data, err := readBoundedFirewallRemovalProcFile(proc, "self/fdinfo/"+strconv.Itoa(fd), 4096)
	if err != nil {
		return 0, "", err
	}
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "Pid:" {
			count++
			pid, err = strconv.Atoi(fields[1])
			if err != nil {
				return 0, "", err
			}
		}
	}
	if count != 1 || pid <= 1 {
		return 0, "", errors.New("APK family handle lacks its original live process")
	}
	return pid, string(data), nil
}
