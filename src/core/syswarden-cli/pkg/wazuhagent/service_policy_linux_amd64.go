//go:build linux && amd64

package wazuhagent

import (
	"errors"
	"io"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

var errAgentServiceState = errors.New("existing or unreadable Wazuh service state requires independent review")

const (
	agentUnit        = "wazuh-agent.service"
	maxUnitEntries   = 8192
	maxUnitInventory = 32768
)

// Installing the vendor unit could make a previously dangling dependency
// effective. Inspect fixed system unit roots without following links,
// loading the unit or interpreting administrator configuration.
func checkAgentUnits(root string, owner int) error {
	var st unix.Stat_t
	fd, err := openConfigMetadata(unix.AT_FDCWD, root, true, &st)
	if err != nil {
		return errAgentServiceState
	}
	defer func() { _ = unix.Close(fd) }()
	if int(st.Uid) != owner || st.Mode&0022 != 0 {
		return errAgentServiceState
	}
	remaining := maxUnitInventory
	for _, path := range []string{
		"etc/systemd/system.control", "run/systemd/system.control", "run/systemd/transient",
		"run/systemd/generator.early", "etc/systemd/system", "etc/systemd/system.attached",
		"run/systemd/system", "run/systemd/system.attached", "run/systemd/generator",
		"usr/local/lib/systemd/system", "usr/lib/systemd/system", "run/systemd/generator.late",
	} {
		if !clearAgentPath(fd, path, owner, &remaining) {
			return errAgentServiceState
		}
	}
	return nil
}

// Only the fixed paths above are traversed. Check each segment under
// its held parent, including ancestors of an absent unit directory.
func clearAgentPath(parent int, path string, owner int, remaining *int) bool {
	name, rest, nested := strings.Cut(path, "/")
	var before, after unix.Stat_t
	fd, err := openConfigMetadata(parent, name, true, &before)
	if err != nil {
		return errors.Is(err, unix.ENOENT)
	}
	defer func() { _ = unix.Close(fd) }()
	if int(before.Uid) != owner || before.Mode&0022 != 0 {
		return false
	}
	if nested {
		if !clearAgentPath(fd, rest, owner, remaining) {
			return false
		}
	} else if !clearAgentUnits(fd, owner, remaining, false) {
		return false
	}
	if unix.Fstatat(parent, name, &after, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false
	}
	if nested {
		// Unrelated activity under /run need not invalidate an inspection.
		return before.Dev == after.Dev && before.Ino == after.Ino && before.Uid == after.Uid &&
			before.Gid == after.Gid && before.Mode == after.Mode
	}
	return identityOf(before) == identityOf(after)
}

func agentPolicyName(name string) bool {
	switch name {
	case agentUnit, "wazuh-.service.d", agentUnit + ".d", agentUnit + ".wants", agentUnit + ".requires", agentUnit + ".upholds":
		return true
	}
	return false
}

// Inspect the link text only. An alias can name the future unit even
// though its own filename is unrelated and its destination is absent.
func clearAgentAlias(parent int, name string) bool {
	var before, after unix.Stat_t
	if unix.Fstatat(parent, name, &before, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false
	}
	if before.Mode&unix.S_IFMT != unix.S_IFLNK {
		return true
	}
	var buf [unix.PathMax]byte
	n, err := unix.Readlinkat(parent, name, buf[:])
	if err != nil || n <= 0 || n >= len(buf) ||
		unix.Fstatat(parent, name, &after, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		identityOf(before) != identityOf(after) {
		return false
	}
	return !agentPolicyName(path.Base(path.Clean(string(buf[:n]))))
}

func clearAgentUnits(parent int, owner int, remaining *int, dependency bool) bool {
	fd, err := unix.Openat(parent, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil || fd < 0 {
		return false
	}
	dir := os.NewFile(uintptr(fd), "system units")
	limit := min(maxUnitEntries, *remaining)
	names, err := dir.Readdirnames(limit + 1)
	if dir.Close() != nil || (err != nil && !errors.Is(err, io.EOF)) || len(names) > limit {
		return false
	}
	*remaining -= len(names)
	for _, name := range names {
		if agentPolicyName(name) || !clearAgentAlias(parent, name) {
			return false
		}
		if !dependency && (strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires") || strings.HasSuffix(name, ".upholds")) {
			if !clearAgentDependency(parent, name, owner, remaining) {
				return false
			}
		}
	}
	return true
}

// Only inspect direct dependencies. Do not follow links or descend into
// arbitrary subdirectories supplied by an installed service.
func clearAgentDependency(parent int, name string, owner int, remaining *int) bool {
	var before, after, entry unix.Stat_t
	fd, err := openConfigMetadata(parent, name, true, &before)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }()
	return int(before.Uid) == owner && before.Mode&0022 == 0 &&
		errors.Is(unix.Fstatat(fd, agentUnit, &entry, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT) &&
		clearAgentUnits(fd, owner, remaining, true) &&
		unix.Fstatat(parent, name, &after, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		identityOf(before) == identityOf(after)
}
