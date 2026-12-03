//go:build linux

package system

import (
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type nativeUpdateMonitor struct {
	units                  *nativeUpdateUnitCustody
	fd                     int
	locks                  []*os.File
	directories            []*pinnedServiceDirectory
	filters                map[int]map[string]bool
	nativeEvents           map[int]nativeUpdateWatchAllowance
	debSharedParentWatches map[int]bool
	failed                 bool
	cron                   *nativeCronWriterCustody
}

func holdNativeUpdateMonitor(ctx context.Context) (_ *nativeUpdateMonitor, result error) {
	if ctx == nil {
		return nil, errors.New("native preservation monitor requires context")
	}
	m := &nativeUpdateMonitor{fd: -1, filters: map[int]map[string]bool{}}
	defer func() {
		if result != nil {
			result = errors.Join(result, m.Close())
		}
	}()
	// This is the existing inode used by every cooperating TOML writer. The
	// historical absence case creates neither a configuration nor an approval.
	for _, path := range []string{"/etc/syswarden/config"} {
		d, err := openExistingPinnedServiceDirectory(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		m.directories = append(m.directories, d)
		if err := unix.Flock(d.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			return nil, errors.New("native update configuration custody is already held")
		}
	}
	if file, err := os.OpenFile("/var/lib/syswarden/activation/.approval.lock", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0); err == nil {
		m.locks = append(m.locks, file)
		info, err := file.Stat()
		if err != nil {
			return nil, err
		}
		st := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Size != 0 {
			return nil, errors.New("native update existing approval lock is unsafe")
		}
		if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			return nil, errors.New("native update approval custody is already held")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var err error
	m.fd, err = unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	add := func(path string, filter map[string]bool) error {
		if len(m.filters) >= 4096 {
			return errors.New("native preservation watch inventory exceeds bound")
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		mask := uint32(unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DONT_FOLLOW)
		if info.IsDir() {
			mask |= unix.IN_ONLYDIR
		}
		wd, err := unix.InotifyAddWatch(m.fd, path, mask)
		if err != nil {
			return err
		}
		if previous, exists := m.filters[wd]; exists {
			if previous == nil || filter == nil {
				m.filters[wd] = nil
			} else {
				for name := range filter {
					previous[name] = true
				}
			}
		} else {
			m.filters[wd] = filter
		}
		return nil
	}
	for _, path := range []string{"/etc/syswarden", "/var/lib/syswarden/activation", "/etc/ssh", "/etc/systemd/system", "/run/systemd/system", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/etc/nftables.d", "/etc/wireguard", "/etc/sysctl.d", "/etc/apt", "/etc/dpkg", "/etc/dnf", "/etc/yum", "/etc/yum.repos.d"} {
		// Watching the nearest existing parent records creation of an originally
		// absent protected subtree, without granting custody over unrelated names.
		missing := path
		for {
			parent := filepath.Dir(missing)
			if _, err := os.Lstat(parent); err == nil {
				if err := add(parent, map[string]bool{filepath.Base(missing): true}); err != nil {
					return nil, err
				}
				break
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			if parent == "/" {
				break
			}
			missing = parent
		}
		err := filepath.WalkDir(path, func(name string, entry fs.DirEntry, walkErr error) error {
			if errors.Is(walkErr, os.ErrNotExist) && name == path {
				return nil
			}
			if walkErr != nil {
				return walkErr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			return add(name, nil)
		})
		if err != nil {
			return nil, err
		}
	}
	for _, path := range []string{"/opt/syswarden/syswarden-auto.conf", "/opt/syswarden/syswarden-auto.conf.migration_backup", "/opt/syswarden/syswarden-auto.conf.migration_backup.migrated", "/opt/syswarden/syswarden-auto.conf.bak", "/var/lib/syswarden/removal-in-progress-v1", "/var/lib/syswarden/removed-awaiting-purge-v1", "/var/lib/.syswarden-removal-finalizing-v1", "/etc/crontab", "/etc/anacrontab", "/etc/nftables.conf", "/etc/sysctl.conf", "/etc/selinux/config", "/etc/yum.conf"} {
		if err := add(filepath.Dir(path), map[string]bool{filepath.Base(path): true}); err != nil {
			return nil, err
		}
		if err := add(path, nil); err != nil {
			return nil, err
		}
	}
	if err := m.Revalidate(ctx); err != nil {
		return nil, err
	}
	return m, nil
}
func (m *nativeUpdateMonitor) Revalidate(ctx context.Context) error {
	if ctx == nil || m == nil || m.fd < 0 || m.failed {
		return errors.New("native preservation watch is unavailable or previously changed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, d := range m.directories {
		named, err := os.Lstat(d.file.Name())
		original, e := d.file.Stat()
		if err != nil || e != nil || !os.SameFile(named, original) {
			m.failed = true
			return errors.New("native preservation configuration directory was replaced")
		}
	}
	buffer := make([]byte, 64<<10)
	for {
		n, err := unix.Read(m.fd, buffer)
		if errors.Is(err, unix.EAGAIN) {
			return ctx.Err()
		}
		if err != nil {
			m.failed = true
			return err
		}
		if n == 0 {
			m.failed = true
			return errors.New("native preservation watch ended")
		}
		for offset := 0; offset < n; {
			if n-offset < 16 {
				m.failed = true
				return errors.New("native preservation event is truncated")
			}
			rawWatch := binary.NativeEndian.Uint32(buffer[offset:])
			if rawWatch > 1<<31-1 {
				m.failed = true
				return errors.New("native preservation watch descriptor is invalid or overflowed")
			}
			wd := int(rawWatch)
			mask := binary.NativeEndian.Uint32(buffer[offset+4:])
			length := int(binary.NativeEndian.Uint32(buffer[offset+12:]))
			if length > n-offset-16 {
				m.failed = true
				return errors.New("native preservation event is excessive")
			}
			name := strings.TrimRight(string(buffer[offset+16:offset+16+length]), "\x00")
			if m.debSharedParentWatches[wd] && mask&(unix.IN_MOVE_SELF|unix.IN_DELETE_SELF|unix.IN_UNMOUNT|unix.IN_IGNORED) != 0 {
				m.failed = true
				return errors.New("shared DEB directory lost its original location during native custody")
			}
			if allowance, native := m.nativeEvents[wd]; native {
				if !allowance.accepts(name, mask) {
					m.failed = true
					return errors.New("preserved service or shared package state changed during native custody")
				}
				offset += 16 + length
				continue
			}
			filter, known := m.filters[wd]
			if !known || mask&(unix.IN_Q_OVERFLOW|unix.IN_IGNORED|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_UNMOUNT) != 0 || filter == nil || name == "" || filter[name] {
				m.failed = true
				return errors.New("preserved administrator or protection state changed during native custody")
			}
			offset += 16 + length
		}
	}
}
func (m *nativeUpdateMonitor) Close() error {
	if m == nil {
		return nil
	}
	var result error
	if m.units != nil {
		result = errors.Join(result, m.units.Close())
		m.units = nil
	}
	if m.cron != nil {
		result = errors.Join(result, m.cron.Close())
		m.cron = nil
	}
	if m.fd >= 0 {
		result = errors.Join(result, unix.Close(m.fd))
		m.fd = -1
	}
	for _, file := range m.locks {
		result = errors.Join(result, file.Close())
	}
	m.locks = nil
	for _, d := range m.directories {
		result = errors.Join(result, closeAPKExecutionDirectory(d))
	}
	m.directories = nil
	return result
}
