//go:build linux && amd64

package wazuhagent

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Host reports the native package version, including any package revision.
// An empty Version on success means both the agent and its tree were absent.
type Host struct {
	Family        string
	Platform      string
	Version       string
	ConfigPresent bool
	// Compare metadata only within one invocation. Never persist it in
	// the public v1 result or use it to authorize changes to the agent.
	config  configIdentity
	release releaseIdentity
	query   fileIdentity
}

// Directory timestamps and sizes can change when an unrelated entry changes.
// Compare the location, ownership and permissions of each directory instead.
type directoryIdentity struct {
	device, inode  uint64
	mode, uid, gid uint32
}

type configIdentity struct {
	fileIdentity
	tree, etc directoryIdentity
}

type fileIdentity struct {
	device, inode     uint64
	mode, uid, gid    uint32
	links             uint64
	size              int64
	changed, modified unix.Timespec
}

func identityOf(st unix.Stat_t) fileIdentity {
	return fileIdentity{st.Dev, st.Ino, st.Mode, st.Uid, st.Gid, st.Nlink, st.Size, st.Ctim, st.Mtim}
}

type hostProbe struct {
	lstat        func(string, *unix.Stat_t) error
	emptyUpdates func(string, fileIdentity) bool
	configStat   func(string) (configIdentity, error)
	run          func(*exec.Cmd) error
}

const releaseLimit = 64 << 10

const (
	debQuery    = "/usr/bin/dpkg-query"
	rpmQuery    = "/usr/bin/rpm"
	debDatabase = "/var/lib/dpkg/status"
	debUpdates  = "/var/lib/dpkg/updates"
	rpmDatabase = "/usr/lib/sysimage/rpm/rpmdb.sqlite"
)

// InspectHost observes existing state only. It never reads agent configuration.
func InspectHost(ctx context.Context) (Host, error) {
	probe := hostProbe{lstat: unix.Lstat, emptyUpdates: emptyUpdateDirectory, configStat: statAgentConfig, run: (*exec.Cmd).Run}
	return probe.inspectRelease(ctx, readOSRelease)
}

// Pin both the distribution selector and the resolved file. A package
// lock does not exclude an independent system restore or OS replacement.
type releaseIdentity struct {
	path             string
	selector, target fileIdentity
}

func (p hostProbe) releaseIdentity() (releaseIdentity, bool) {
	const selector = "/etc/os-release"
	var st unix.Stat_t
	if !p.trusted("/etc", unix.S_IFDIR) || p.lstat(selector, &st) != nil || st.Uid != 0 {
		return releaseIdentity{}, false
	}
	path := selector
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		dest, err := os.Readlink(selector)
		if err != nil || (dest != "../usr/lib/os-release" && dest != "/usr/lib/os-release") {
			return releaseIdentity{}, false
		}
		path = "/usr/lib/os-release"
	}
	target, ok := p.trustedIdentity(path, unix.S_IFREG)
	if !ok || target.size > releaseLimit || (path == selector && target != identityOf(st)) {
		return releaseIdentity{}, false
	}
	return releaseIdentity{path, identityOf(st), target}, true
}

func (before releaseIdentity) current(p hostProbe) bool {
	after, ok := p.releaseIdentity()
	return ok && before == after
}

// The database is expected to change on installation. The query tool
// and release selector must remain the ones used for the initial review.
func (p hostProbe) currentInputs(before Host) bool {
	var tool string
	switch before.Family {
	case "deb":
		tool = debQuery
	case "rpm":
		tool = rpmQuery
	default:
		return false
	}
	return before.release.current(p) && p.unchangedFile(tool, before.query)
}

func readOSRelease(source releaseIdentity) (string, bool) {
	fd, err := unix.Openat2(unix.AT_FDCWD, source.path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return "", false
	}
	file := os.NewFile(uintptr(fd), source.path)
	defer func() { _ = file.Close() }()
	same := func() bool {
		var st unix.Stat_t
		return unix.Fstat(int(file.Fd()), &st) == nil && identityOf(st) == source.target
	}
	if !same() {
		return "", false
	}
	raw, err := io.ReadAll(io.LimitReader(file, releaseLimit+1))
	if err != nil || int64(len(raw)) != source.target.size || !same() {
		return "", false
	}
	return string(raw), true
}

func (p hostProbe) inspectRelease(ctx context.Context, read func(releaseIdentity) (string, bool)) (Host, error) {
	before, ok := p.releaseIdentity()
	if !ok {
		return Host{}, errors.New("untrusted OS release metadata")
	}
	raw, ok := read(before)
	if !ok || !before.current(p) {
		return Host{}, errors.New("cannot establish stable OS release metadata")
	}
	host, err := p.inspect(ctx, raw)
	if err != nil {
		return Host{}, err
	}
	if !before.current(p) {
		return Host{}, errors.New("OS release metadata changed during host inspection")
	}
	// The package guard and final inspection must observe this same
	// selector and file, even when a replacement names the same platform.
	host.release = before
	return host, nil
}

func (p hostProbe) trusted(path string, kind uint32) bool {
	_, ok := p.trustedIdentity(path, kind)
	return ok
}

func (p hostProbe) trustedIdentity(path string, kind uint32) (fileIdentity, bool) {
	if path != "/" && !p.trusted(filepath.Dir(path), unix.S_IFDIR) {
		return fileIdentity{}, false
	}
	var st unix.Stat_t
	if p.lstat(path, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 || st.Mode&unix.S_IFMT != kind {
		return fileIdentity{}, false
	}
	if kind != unix.S_IFDIR && (st.Size <= 0 || st.Mode&0400 == 0 || st.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 ||
		(strings.HasPrefix(path, "/usr/bin/") && st.Mode&0100 == 0)) {
		return fileIdentity{}, false
	}
	return identityOf(st), true
}

// A query cannot establish absence from one inventory and report it for
// another. Recheck trusted ancestors and compare the file, excluding atime.
func (p hostProbe) unchangedFile(path string, before fileIdentity) bool {
	after, ok := p.trustedIdentity(path, unix.S_IFREG)
	return ok && after == before
}

var releaseKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
var enterpriseLinux10 = regexp.MustCompile(`^10(\.(0|[1-9][0-9]*))?$`)

func identifyHost(raw string) (Host, error) {
	invalid := errors.New("ambiguous OS release metadata")
	if len(raw) > releaseLimit || strings.ContainsAny(raw, "\x00\r") {
		return Host{}, invalid
	}
	values := make(map[string]string)
	for line := range strings.SplitSeq(raw, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !releaseKey.MatchString(key) {
			return Host{}, invalid
		}
		if key != "ID" && key != "VERSION_ID" {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if value == "" || values[key] != "" {
			return Host{}, invalid
		}
		values[key] = value
	}
	id, version := values["ID"], values["VERSION_ID"]
	switch {
	case id == "debian" && version == "13", id == "ubuntu" && version == "24.04":
		return Host{Family: "deb", Platform: id + "-" + version}, nil
	case (id == "almalinux" || id == "rhel") && enterpriseLinux10.MatchString(version):
		return Host{Family: "rpm", Platform: id + "-10"}, nil
	default:
		return Host{}, errors.New("unsupported OS for Wazuh agent evaluation")
	}
}

func configIdentityOf(tree, etc, file unix.Stat_t) configIdentity {
	directory := func(st unix.Stat_t) directoryIdentity {
		return directoryIdentity{st.Dev, st.Ino, st.Mode, st.Uid, st.Gid}
	}
	return configIdentity{identityOf(file), directory(tree), directory(etc)}
}

func openConfigMetadata(parent int, name string, directory bool, st *unix.Stat_t) (int, error) {
	how := unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS}
	if directory {
		how.Flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat2(parent, name, &how)
	if err != nil {
		return -1, err
	}
	if err := unix.Fstat(fd, st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// The service can write the etc directory. Hold all three metadata-only
// descriptors until the names have been checked again in reverse order.
// Never read the contents or infer ownership from this observation.
func statAgentConfig(root string) (configIdentity, error) {
	var tree, etc, file unix.Stat_t
	treeFD, err := openConfigMetadata(unix.AT_FDCWD, root, true, &tree)
	if err != nil {
		return configIdentity{}, err
	}
	defer func() { _ = unix.Close(treeFD) }()
	etcFD, err := openConfigMetadata(treeFD, "etc", true, &etc)
	if err != nil {
		return configIdentity{}, err
	}
	defer func() { _ = unix.Close(etcFD) }()
	fileFD, err := openConfigMetadata(etcFD, "ossec.conf", false, &file)
	if err != nil {
		return configIdentity{}, err
	}
	defer func() { _ = unix.Close(fileFD) }()

	var namedTree, namedEtc, namedFile unix.Stat_t
	if err := unix.Fstatat(etcFD, "ossec.conf", &namedFile, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return configIdentity{}, err
	}
	if err := unix.Fstatat(treeFD, "etc", &namedEtc, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return configIdentity{}, err
	}
	if err := unix.Fstatat(unix.AT_FDCWD, root, &namedTree, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return configIdentity{}, err
	}
	observed := configIdentityOf(tree, etc, file)
	if observed != configIdentityOf(namedTree, namedEtc, namedFile) {
		return configIdentity{}, errStale
	}
	return observed, nil
}

func (p hostProbe) inspect(ctx context.Context, release string) (Host, error) {
	if ctx == nil {
		return Host{}, errors.New("host inspection requires a context")
	}
	if err := ctx.Err(); err != nil {
		return Host{}, err
	}
	host, err := identifyHost(release)
	if err != nil {
		return Host{}, err
	}
	inventory, ok := p.dispatchInventory(host.Family)
	if !ok {
		return Host{}, errors.New("untrusted native package tool or database")
	}
	host.query = inventory.query
	host.Version, err = p.agentVersion(ctx, inventory)
	if err != nil {
		return Host{}, err
	}
	var st unix.Stat_t
	if host.Version == "" {
		if !p.trusted("/var", unix.S_IFDIR) || !errors.Is(p.lstat("/var/ossec", &st), unix.ENOENT) {
			return Host{}, errors.New("cannot establish absence of an existing Wazuh tree")
		}
	} else {
		if !p.trusted("/var/ossec", unix.S_IFDIR) {
			return Host{}, errors.New("untrusted Wazuh agent directory")
		}
		config, err := p.configStat("/var/ossec")
		if err != nil || config.tree.uid != 0 || config.tree.mode&0022 != 0 ||
			config.tree.mode&unix.S_IFMT != unix.S_IFDIR || config.etc.mode&unix.S_IFMT != unix.S_IFDIR ||
			config.uid != 0 || config.mode&unix.S_IFMT != unix.S_IFREG || config.mode&0422 != 0400 ||
			config.links != 1 || config.size <= 0 {
			return Host{}, errors.New("installed Wazuh agent configuration is missing or unsafe")
		}
		host.ConfigPresent = true
		host.config = config
	}
	// The package inventory and the tree must describe the same
	// installation, including an observation of complete absence.
	if !inventory.current(p) {
		return Host{}, errors.New("native package inventory changed during Wazuh host inspection")
	}
	if err := ctx.Err(); err != nil {
		return Host{}, err
	}
	return host, nil
}

type queryOutput struct {
	data     strings.Builder
	limit    int
	overflow bool
}

func (out *queryOutput) Write(data []byte) (int, error) {
	if len(data) > out.limit-out.data.Len() {
		out.overflow = true
		return 0, errors.New("unexpected package query output")
	}
	return out.data.Write(data)
}

// Compare the same package inventory across each query and across the
// guard's authorization exchange. A native lock cannot exclude a restore.
type dispatchInventory struct {
	family            string
	query             fileIdentity
	database, updates fileIdentity
	wal, journal, shm fileIdentity
}

// SQLite journals and shared memory may be absent or empty.
// Observe metadata only. An unreadable path cannot establish absence.
func (p hostProbe) rpmSidecar(path string) (fileIdentity, bool) {
	var st unix.Stat_t
	if err := p.lstat(path, &st); err != nil {
		return fileIdentity{}, errors.Is(err, unix.ENOENT)
	}
	if st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 ||
		st.Mode&(unix.S_ISUID|unix.S_ISGID|0422) != 0400 || st.Size < 0 {
		return fileIdentity{}, false
	}
	return identityOf(st), true
}

// A stable directory identity can still describe pending dpkg updates.
// Look for at most one name without following links or opening any entry.
func emptyUpdateDirectory(path string, expected fileIdentity) bool {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return false
	}
	dir := os.NewFile(uintptr(fd), path)
	defer func() { _ = dir.Close() }()
	same := func() bool {
		var st unix.Stat_t
		return unix.Fstat(int(dir.Fd()), &st) == nil && identityOf(st) == expected
	}
	if !same() {
		return false
	}
	names, err := dir.Readdirnames(1)
	return err == io.EOF && len(names) == 0 && same()
}

func (p hostProbe) checkedUpdates() (fileIdentity, bool) {
	before, ok := p.trustedIdentity(debUpdates, unix.S_IFDIR)
	if !ok || p.emptyUpdates == nil || !p.emptyUpdates(debUpdates, before) {
		return fileIdentity{}, false
	}
	after, ok := p.trustedIdentity(debUpdates, unix.S_IFDIR)
	return before, ok && before == after
}

func (p hostProbe) dispatchInventory(family string) (dispatchInventory, bool) {
	result := dispatchInventory{family: family}
	var ok bool
	switch family {
	case "deb":
		if result.query, ok = p.trustedIdentity(debQuery, unix.S_IFREG); !ok {
			return dispatchInventory{}, false
		}
		if result.database, ok = p.trustedIdentity(debDatabase, unix.S_IFREG); !ok {
			return dispatchInventory{}, false
		}
		result.updates, ok = p.checkedUpdates()
	case "rpm":
		if result.query, ok = p.trustedIdentity(rpmQuery, unix.S_IFREG); !ok {
			return dispatchInventory{}, false
		}
		// The sidecar names share the previously checked database directory.
		if result.database, ok = p.trustedIdentity(rpmDatabase, unix.S_IFREG); !ok {
			return dispatchInventory{}, false
		}
		if result.wal, ok = p.rpmSidecar(rpmDatabase + "-wal"); !ok {
			return dispatchInventory{}, false
		}
		if result.journal, ok = p.rpmSidecar(rpmDatabase + "-journal"); !ok {
			return dispatchInventory{}, false
		}
		result.shm, ok = p.rpmSidecar(rpmDatabase + "-shm")
	}
	if !ok {
		return dispatchInventory{}, false
	}
	return result, true
}

func (before dispatchInventory) current(p hostProbe) bool {
	after, ok := p.dispatchInventory(before.family)
	return ok && after == before
}

// Require a successful inventory with the native manager itself registered.
// No error code or localized diagnostic can establish absence.
func (p hostProbe) agentVersion(ctx context.Context, inventory dispatchInventory) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch inventory.family {
	case "deb":
		cmd = exec.CommandContext(ctx, debQuery, "--no-pager", "--show",
			"--showformat=${Package}\t${Architecture}\t${Status}\t${Version}\n")
	case "rpm":
		cmd = exec.CommandContext(ctx, rpmQuery, "--noplugins", "--dbpath", "/usr/lib/sysimage/rpm",
			"--query", "--all", "--queryformat", "%{NAME}\t%{ARCH}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\n")
	default:
		return "", errors.New("unsupported package family")
	}
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent", "LC_ALL=C", "LANG=C", "PATH=/usr/bin"}
	cmd.WaitDelay = time.Second
	stdout, stderr := &queryOutput{limit: 4 << 20}, &queryOutput{}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := p.run(cmd)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil || stdout.overflow || stderr.overflow || !inventory.current(p) {
		return "", errors.New("native package inventory failed or emitted unexpected output")
	}
	return inventoryVersion(inventory.family, stdout.data.String())
}

var packageVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[1-9][0-9]*)?$`)

func inventoryVersion(family, raw string) (string, error) {
	invalid := errors.New("incomplete or ambiguous native package inventory")
	if !strings.HasSuffix(raw, "\n") || strings.ContainsAny(raw, "\x00\r") {
		return "", invalid
	}
	manager, arch, state := "dpkg", "amd64", "install ok installed"
	if family == "rpm" {
		manager, arch, state = "rpm", "x86_64", "0"
	}
	foundManager, agentHeld := false, false
	version := ""
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		fields := strings.SplitN(line, "\t", 5)
		if len(fields) != 4 || fields[0] == "" || strings.ContainsAny(fields[0], " :") {
			return "", invalid
		}
		switch fields[0] {
		case "wazuh-manager":
			return "", errors.New("existing Wazuh manager registration requires administrator review")
		case manager, "wazuh-agent":
			held := family == "deb" && fields[0] == "wazuh-agent" && fields[2] == "hold ok installed"
			if fields[1] != arch || (fields[2] != state && !held) || fields[3] == "" {
				return "", invalid
			}
			if fields[0] == manager {
				if foundManager {
					return "", invalid
				}
				foundManager = true
				continue
			}
			if version != "" || len(fields[3]) > 64 || !packageVersion.MatchString(fields[3]) ||
				(family == "rpm" && !strings.Contains(fields[3], "-")) {
				return "", invalid
			}
			version, agentHeld = fields[3], held
		}
	}
	if !foundManager {
		return "", invalid
	}
	if agentHeld {
		return "", errors.New("preserve the administrator's Wazuh agent package hold and review the installation independently")
	}
	return version, nil
}
