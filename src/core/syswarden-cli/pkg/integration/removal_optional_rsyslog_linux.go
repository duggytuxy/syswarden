//go:build linux

package integration

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// An absent optional consumer cannot be restarted. This path is narrower than
// missing configuration: installed executables retain the existing restart
// barrier, and any remaining producer, service or teardown evidence refuses it.
func attestAbsentOptionalRsyslog() (bool, error) {
	present, err := inspectTrustedExecutablePresenceUsing(trustedRsyslogdPath, lstatTrustedPath, os.Readlink)
	if err != nil || present {
		return false, err
	}
	verify := func() error {
		for _, path := range []string{
			"/etc/rsyslog.conf", "/etc/init.d/rsyslog", "/etc/conf.d/rsyslog",
			"/etc/systemd/system/rsyslog.service", "/etc/systemd/system/rsyslog.service.d",
			"/usr/lib/systemd/system/rsyslog.service", "/usr/lib/systemd/system/rsyslog.service.d",
			"/run/systemd/system/rsyslog.service", "/run/systemd/system/rsyslog.service.d",
			"/run/rsyslogd.pid", "/run/rsyslog.pid", "/run/openrc/started/rsyslog",
			"/run/openrc/starting/rsyslog", "/run/openrc/stopping/rsyslog", "/run/openrc/daemons/rsyslog",
		} {
			if err := attestOptionalRsyslogPathAbsent(path, 0, 0); err != nil {
				return err
			}
		}
		if err := attestCompletedRsyslogTeardownForOfflinePackageRemoval(); err != nil {
			return err
		}
		present, err := inspectTrustedExecutablePresenceUsing(trustedRsyslogdPath, lstatTrustedPath, os.Readlink)
		if err != nil {
			return err
		}
		if present {
			return fmt.Errorf("optional rsyslog executable appeared during removal attestation")
		}
		return nil
	}
	if err := verify(); err != nil {
		return false, err
	}
	if err := attestNoOptionalRsyslogProcess(); err != nil {
		return false, err
	}
	return true, verify()
}

// Every existing ancestor is pinned and ordinary. Only the fixed OpenRC
// runtime directories accept its root-group-writable 0775 mode. A missing
// ancestor proves absence; symlinks never become absence.
func attestOptionalRsyslogPathAbsent(path string, uid, gid uint32) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return fmt.Errorf("invalid optional rsyslog path")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return attestOptionalRsyslogPathAbsentAt(fd, strings.Split(strings.TrimPrefix(path, "/"), "/"), uid, gid)
}

func attestOptionalRsyslogPathAbsentAt(parent int, parts []string, uid, gid uint32) error {
	fd, err := unix.FcntlInt(uintptr(parent), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	for i, name := range parts {
		var parent unix.Stat_t
		if err := unix.Fstat(fd, &parent); err != nil || !trustedOptionalRsyslogAncestor(parent, strings.Join(parts[:i], "/"), uid, gid) {
			return fmt.Errorf("unsafe optional rsyslog ancestor at /%s", strings.Join(parts[:i], "/"))
		}
		var status unix.Stat_t
		err := unix.Fstatat(fd, name, &status, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if err != nil {
			return err
		}
		if i == len(parts)-1 {
			return fmt.Errorf("optional rsyslog state remains at %s", strings.Join(parts, "/"))
		}
		next, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		_ = unix.Close(fd)
		fd = next
	}
	return fmt.Errorf("optional rsyslog absence was not established")
}

func trustedOptionalRsyslogAncestor(status unix.Stat_t, relative string, uid, gid uint32) bool {
	if status.Uid != uid || status.Gid != gid || status.Mode&unix.S_IFMT != unix.S_IFDIR || status.Mode&07000 != 0 {
		return false
	}
	if status.Mode&0022 == 0 {
		return true
	}
	// Match the native service observer's existing OpenRC runtime contract.
	// Configuration parents and unrelated directories retain the strict mode.
	switch relative {
	case "run/openrc", "run/openrc/started", "run/openrc/starting", "run/openrc/stopping", "run/openrc/daemons":
		return status.Mode&0777 == 0775
	default:
		return false
	}
}

func attestNoOptionalRsyslogProcess() error {
	fd, err := unix.Open("/proc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	proc := os.NewFile(uintptr(fd), "proc")
	defer func() { _ = proc.Close() }()
	var filesystem unix.Statfs_t
	if err := unix.Fstatfs(fd, &filesystem); err != nil || filesystem.Type != unix.PROC_SUPER_MAGIC {
		return fmt.Errorf("optional rsyslog process inventory requires kernel procfs")
	}
	return attestNoOptionalRsyslogProcessIn(proc)
}

func attestNoOptionalRsyslogProcessIn(proc *os.File) error {
	if proc == nil {
		return fmt.Errorf("optional rsyslog process inventory is unavailable")
	}
	names, err := proc.Readdirnames(131073)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(names) > 131072 {
		return fmt.Errorf("optional rsyslog process inventory exceeds its bound")
	}
	for _, name := range names {
		pid, err := strconv.ParseUint(name, 10, 31)
		if err != nil || pid == 0 || strconv.FormatUint(pid, 10) != name {
			continue
		}
		fd, err := unix.Openat(int(proc.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			return err
		}
		err = attestOptionalRsyslogProcessEntry(fd, name)
		_ = unix.Close(fd)
		if err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
			return err
		}
	}
	return nil
}

func attestOptionalRsyslogProcessEntry(fd int, pid string) error {
	comm, err := readJournaldProcessFile(fd, "comm")
	if err != nil {
		return err
	}
	if strings.TrimSuffix(string(comm), "\n") == "rsyslogd" {
		return fmt.Errorf("live optional rsyslog producer remains")
	}
	target := make([]byte, 4097)
	n, err := unix.Readlinkat(fd, "exe", target)
	if err == nil {
		if n >= len(target) {
			return fmt.Errorf("optional producer executable exceeds its bound")
		}
		path := strings.TrimSuffix(string(target[:n]), " (deleted)")
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return fmt.Errorf("optional producer executable is ambiguous")
		}
		if filepath.Base(path) == "rsyslogd" {
			return fmt.Errorf("live optional rsyslog executable remains")
		}
		return nil
	}
	if !errors.Is(err, unix.ENOENT) {
		return err
	}
	// Only a kernel thread or a zombie has a legitimate live entry without exe.
	raw, readErr := readJournaldProcessFile(fd, "stat")
	if readErr != nil {
		return readErr
	}
	end := strings.LastIndex(string(raw), ") ")
	if !strings.HasPrefix(string(raw), pid+" (") || end < 0 {
		return fmt.Errorf("optional producer process identity is malformed")
	}
	fields := strings.Fields(string(raw[end+2:]))
	if len(fields) < 7 {
		return fmt.Errorf("optional producer process identity is incomplete")
	}
	flags, parseErr := strconv.ParseUint(fields[6], 10, 64)
	if parseErr != nil || fields[0] != "Z" && flags&0x00200000 == 0 {
		return fmt.Errorf("live optional producer executable cannot be observed")
	}
	return nil
}
