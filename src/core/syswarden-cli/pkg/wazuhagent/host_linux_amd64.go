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
	config fileIdentity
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
	lstat      func(string, *unix.Stat_t) error
	configStat func(*unix.Stat_t) error
	run        func(*exec.Cmd) error
}

const releaseLimit = 64 << 10

// InspectHost observes existing state only. It never reads agent configuration.
func InspectHost(ctx context.Context) (Host, error) {
	probe := hostProbe{unix.Lstat, statAgentConfig, (*exec.Cmd).Run}
	path, err := filepath.EvalSymlinks("/etc/os-release")
	if err != nil || (path != "/etc/os-release" && path != "/usr/lib/os-release") ||
		!probe.trusted("/etc", unix.S_IFDIR) || !probe.trusted(path, unix.S_IFREG) {
		return Host{}, errors.New("untrusted OS release metadata")
	}
	file, err := os.Open(path)
	if err != nil {
		return Host{}, errors.New("cannot open OS release metadata")
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, releaseLimit+1))
	if err != nil {
		return Host{}, errors.New("cannot read OS release metadata")
	}
	return probe.inspect(ctx, string(raw))
}

func (p hostProbe) trusted(path string, kind uint32) bool {
	if path != "/" && !p.trusted(filepath.Dir(path), unix.S_IFDIR) {
		return false
	}
	var st unix.Stat_t
	if p.lstat(path, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 || st.Mode&unix.S_IFMT != kind {
		return false
	}
	if kind == unix.S_IFDIR {
		return true
	}
	if st.Size <= 0 || st.Mode&0400 == 0 || st.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
		return false
	}
	return !strings.HasPrefix(path, "/usr/bin/") || st.Mode&0100 != 0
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

// The service can write the etc directory. Pin a metadata-only descriptor
// without following any links. Presence here grants no authority to edit.
func statAgentConfig(st *unix.Stat_t) error {
	fd, err := unix.Openat2(unix.AT_FDCWD, "/var/ossec/etc/ossec.conf", &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return unix.Fstat(fd, st)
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
	host.Version, err = p.agentVersion(ctx, host.Family)
	if err != nil {
		return Host{}, err
	}
	var st unix.Stat_t
	if host.Version == "" {
		if !p.trusted("/var", unix.S_IFDIR) || !errors.Is(p.lstat("/var/ossec", &st), unix.ENOENT) {
			return Host{}, errors.New("cannot establish absence of an existing Wazuh tree")
		}
	} else {
		if !p.trusted("/var/ossec", unix.S_IFDIR) || p.configStat(&st) != nil || st.Uid != 0 ||
			st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0422 != 0400 || st.Nlink != 1 || st.Size <= 0 {
			return Host{}, errors.New("installed Wazuh agent configuration is missing or unsafe")
		}
		host.ConfigPresent = true
		host.config = identityOf(st)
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

// Require a successful inventory with the native manager itself registered.
// No error code or localized diagnostic can establish absence.
func (p hostProbe) agentVersion(ctx context.Context, family string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	var database string
	switch family {
	case "deb":
		database = "/var/lib/dpkg/status"
		cmd = exec.CommandContext(ctx, "/usr/bin/dpkg-query", "--no-pager", "--show",
			"--showformat=${Package}\t${Architecture}\t${Status}\t${Version}\n")
	case "rpm":
		database = "/usr/lib/sysimage/rpm/rpmdb.sqlite"
		cmd = exec.CommandContext(ctx, "/usr/bin/rpm", "--noplugins", "--dbpath", "/usr/lib/sysimage/rpm",
			"--query", "--all", "--queryformat", "%{NAME}\t%{ARCH}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\n")
	default:
		return "", errors.New("unsupported package family")
	}
	if !p.trusted(cmd.Path, unix.S_IFREG) || !p.trusted(database, unix.S_IFREG) {
		return "", errors.New("untrusted native package tool or database")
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
	if err != nil || stdout.overflow || stderr.overflow {
		return "", errors.New("native package inventory failed or emitted unexpected output")
	}
	return inventoryVersion(family, stdout.data.String())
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
	foundManager := false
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
			if fields[1] != arch || fields[2] != state || fields[3] == "" {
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
			version = fields[3]
		}
	}
	if !foundManager {
		return "", invalid
	}
	return version, nil
}
