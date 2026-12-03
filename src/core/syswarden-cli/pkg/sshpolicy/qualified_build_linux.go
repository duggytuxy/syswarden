//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

//go:embed qualified_debian13_manifest.json
var sshQualifiedDebian13Manifest []byte

type sshQualifiedFile struct {
	SHA256  string `json:"sha256"`
	Package string `json:"package"`
	Version string `json:"version"`
}

type sshQualifiedManifest struct {
	Schema  int                         `json:"schema"`
	Purpose string                      `json:"purpose"`
	Files   map[string]sshQualifiedFile `json:"files"`
	Aliases map[string]string           `json:"aliases"`
}

type sshQualifiedBuild struct {
	root      *os.File
	uid       int
	manifest  sshQualifiedManifest
	inventory inventorySnapshot
	custody   *sshConfigurationCustody
	digest    string
}

const sshQualifiedLoader = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
const sshQualifiedLibc = "/usr/lib/x86_64-linux-gnu/libc.so.6"
const sshQualifiedOpenSSLConfig = "a65a2cb9f4ee8ffdc7ef4f0ac600c0bdafb95b7b1ab457188ac610a62f5ad6b3"

func pinSSHQualifiedBuild(ctx context.Context, root *os.File, uid int) (_ *sshQualifiedBuild, err error) {
	if ctx == nil || root == nil || uid < 0 {
		return nil, ErrInventoryUnsafe
	}
	var manifest sshQualifiedManifest
	if err := json.Unmarshal(sshQualifiedDebian13Manifest, &manifest); err != nil || manifest.Schema != 1 || manifest.Purpose != "syswarden-qualified-openssh-debian13-amd64-v1" || len(manifest.Files) != 25 {
		return nil, ErrInventoryUnsafe
	}
	q := &sshQualifiedBuild{root: root, uid: uid, manifest: manifest, digest: digestBytes(sshQualifiedDebian13Manifest)}
	q.inventory, err = q.capture()
	if err != nil {
		return nil, fmt.Errorf("installed OpenSSH build or its inputs are outside the qualified Debian AMD64 contract: %w", err)
	}
	q.custody, err = pinSSHInventoryCustody(ctx, root, uid, q.inventory, q.capture)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, q.Close())
		}
	}()
	if err = errors.Join(ctx.Err(), q.check()); err != nil {
		return nil, err
	}
	return q, nil
}

func (q *sshQualifiedBuild) capture() (inventorySnapshot, error) {
	if q == nil || q.root == nil || len(q.manifest.Files) != 25 {
		return inventorySnapshot{}, ErrInventoryUnsafe
	}
	reader := inventoryReader{root: q.root, uid: q.uid, state: inventorySnapshot{files: map[string][]byte{}, nodes: map[string]inventoryStamp{}, entries: map[string][]string{}, links: map[string]string{}}}
	for _, name := range sortedKeys(q.manifest.Files) {
		expected := q.manifest.Files[name]
		if !lowerDigest.MatchString(expected.SHA256) || !strings.HasPrefix(name, "/usr/") || path.Clean(name) != name {
			return inventorySnapshot{}, ErrInventoryUnsafe
		}
		directory, err := reader.openDirectory(path.Dir(name))
		if err != nil || directory == nil {
			return inventorySnapshot{}, fmt.Errorf("qualify fixed input %s: %w", name, errors.Join(ErrInventoryUnsafe, err))
		}
		file, state, hash, err := readSSHQualifiedImage(directory, path.Base(name), q.uid)
		if file != nil {
			err = errors.Join(err, file.Close())
		}
		err = errors.Join(err, directory.Close())
		if err != nil || hash != expected.SHA256 {
			return inventorySnapshot{}, fmt.Errorf("qualify fixed image or alias %s: %w", name, errors.Join(ErrInventoryChanged, err))
		}
		if err = reader.observe(name, state); err != nil {
			return inventorySnapshot{}, err
		}
		reader.state.files[name] = []byte(hash)
	}
	for _, name := range sortedKeys(q.manifest.Aliases) {
		directory, err := reader.openDirectory(path.Dir(name))
		if err != nil || directory == nil {
			return inventorySnapshot{}, fmt.Errorf("qualify fixed input %s: %w", name, errors.Join(ErrInventoryUnsafe, err))
		}
		var before, after unix.Stat_t
		err = unix.Fstatat(int(directory.Fd()), path.Base(name), &before, unix.AT_SYMLINK_NOFOLLOW)
		var wire [4097]byte
		n, linkErr := unix.Readlinkat(int(directory.Fd()), path.Base(name), wire[:])
		err = errors.Join(err, linkErr, unix.Fstatat(int(directory.Fd()), path.Base(name), &after, unix.AT_SYMLINK_NOFOLLOW), directory.Close())
		if err != nil || before.Mode&unix.S_IFMT != unix.S_IFLNK || int64(before.Uid) != int64(q.uid) || before.Nlink != 1 || stamp(before) != stamp(after) || n < 1 || n > 4096 || string(wire[:n]) != q.manifest.Aliases[name] {
			return inventorySnapshot{}, fmt.Errorf("qualify fixed image or alias %s: %w", name, errors.Join(ErrInventoryChanged, err))
		}
		if err = reader.observe(name, stamp(before)); err != nil {
			return inventorySnapshot{}, err
		}
		reader.state.links[name] = string(wire[:n])
	}
	for _, name := range []string{"/etc/ld.so.cache", "/etc/ssl/openssl.cnf", "/etc/nsswitch.conf", "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/hosts"} {
		data, exists, err := reader.readFile(name)
		if err != nil || !exists {
			return inventorySnapshot{}, fmt.Errorf("qualify fixed input %s: %w", name, errors.Join(ErrInventoryUnsafe, err))
		}
		if name == "/etc/ssl/openssl.cnf" && digestBytes(data) != sshQualifiedOpenSSLConfig {
			return inventorySnapshot{}, errors.New("OpenSSL configuration is outside the qualified stock subset")
		}
		if name == "/etc/nsswitch.conf" {
			if err := qualifySSHNameServices(data); err != nil {
				return inventorySnapshot{}, err
			}
		}
	}
	// Debian restores libwrap in sshd-session. Active wrapper rules can run
	// commands or add another policy source, so this bounded contract accepts
	// only absent or comment-only rule files and retains their exact custody.
	for _, name := range []string{"/etc/hosts.allow", "/etc/hosts.deny"} {
		data, _, err := reader.readFile(name)
		if err != nil {
			return inventorySnapshot{}, fmt.Errorf("qualify fixed input %s: %w", name, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(strings.SplitN(line, "#", 2)[0]) != "" {
				return inventorySnapshot{}, errors.New("active TCP wrapper rules are outside the qualified stock consumption subset")
			}
		}
	}
	for _, name := range []string{"/etc/ld.so.preload", "/usr/lib/x86_64-linux-gnu/glibc-hwcaps", "/usr/lib/glibc-hwcaps", "/usr/lib64/glibc-hwcaps", "/usr/lib/x86_64-linux-gnu/tls", "/usr/lib/tls", "/usr/lib64/tls"} {
		_, exists, err := reader.readFile(name)
		if err != nil || exists {
			return inventorySnapshot{}, fmt.Errorf("qualify fixed input %s: %w", name, errors.Join(ErrInventoryUnsafe, err))
		}
	}
	return reader.state, nil
}

func readSSHQualifiedImage(directory *os.File, name string, uid int) (file *os.File, state inventoryStamp, digest string, err error) {
	if directory == nil || name == "" || path.Base(name) != name {
		return nil, state, "", ErrInventoryUnsafe
	}
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, state, "", err
	}
	file = os.NewFile(uintptr(fd), "qualified-openssh-build")
	defer func() {
		if err != nil {
			err = errors.Join(err, file.Close())
			file = nil
		}
	}()
	var before, after, named unix.Stat_t
	if err = unix.Fstat(fd, &before); err != nil {
		return file, state, "", err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07022 != 0 || int64(before.Uid) != int64(uid) || before.Nlink != 1 || before.Size < 20 || before.Size > 64<<20 {
		return file, state, "", ErrInventoryUnsafe
	}
	var header [20]byte
	if _, err = file.ReadAt(header[:], 0); err != nil {
		return file, state, "", err
	}
	if !bytes.Equal(header[:7], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1}) || header[18] != 62 || header[19] != 0 {
		return file, state, "", ErrInventoryUnsafe
	}
	hash := sha256.New()
	var n int64
	n, err = io.Copy(hash, io.LimitReader(file, 64<<20+1))
	if err != nil || n != before.Size {
		return file, state, "", errors.Join(ErrInventoryChanged, err)
	}
	err = errors.Join(unix.Fstat(fd, &after), unix.Fstatat(int(directory.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW))
	if err != nil || stamp(before) != stamp(after) || stamp(before) != stamp(named) {
		return file, state, "", errors.Join(ErrInventoryChanged, err)
	}
	return file, stamp(before), fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func qualifySSHNameServices(data []byte) error {
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || seen[key] || strings.TrimSpace(value) != "files" {
			return errors.New("qualified SSH activation requires explicit files-only name services")
		}
		switch key {
		case "passwd", "group", "shadow", "gshadow", "hosts", "networks", "protocols", "services", "ethers", "rpc", "netgroup":
		default:
			return ErrInventoryUnsafe
		}
		seen[key] = true
	}
	for _, name := range []string{"passwd", "group", "shadow", "hosts"} {
		if !seen[name] {
			return ErrInventoryUnsafe
		}
	}
	return nil
}

func (q *sshQualifiedBuild) check() error {
	if q == nil || q.custody == nil {
		return ErrInventoryClosed
	}
	return q.custody.check()
}
func (q *sshQualifiedBuild) Close() error {
	if q == nil {
		return nil
	}
	err := q.custody.Close()
	q.custody = nil
	return err
}

// The installed qualified loader resolves each executable under the exact
// guarded cache, aliases and directories. No shell, PATH search, ldd script,
// caller-selected loader or environment override participates.
func (q *sshQualifiedBuild) checkResolution(ctx context.Context, environment []string) error {
	if err := errors.Join(ctx.Err(), q.check(), qualifySSHEnvironment(environment)); err != nil {
		return err
	}
	for _, executable := range []string{"/usr/sbin/sshd", "/usr/lib/openssh/sshd-auth", "/usr/lib/openssh/sshd-session"} {
		child, cancel := context.WithTimeout(ctx, 5*time.Second)
		openImage := func(name string) (*os.File, error) {
			fd, err := unix.Openat2(int(q.root.Fd()), strings.TrimPrefix(name, "/"), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
			if err != nil {
				return nil, err
			}
			file := os.NewFile(uintptr(fd), "qualified-loader-input")
			var current unix.Stat_t
			if err := unix.Fstat(fd, &current); err != nil || stamp(current) != q.inventory.nodes[name] {
				return nil, errors.Join(ErrInventoryChanged, err, file.Close())
			}
			return file, nil
		}
		loader, err := openImage(sshQualifiedLoader)
		if err != nil {
			cancel()
			return err
		}
		target, err := openImage(executable)
		if err != nil {
			cancel()
			return errors.Join(err, loader.Close())
		}
		command := exec.CommandContext(child, "/proc/self/fd/3", "--list", "/proc/self/fd/4")
		command.ExtraFiles = []*os.File{loader, target}
		command.WaitDelay = time.Second
		command.Env = slices.Clone(environment)
		var output parserOutput
		command.Stdout, command.Stderr = &output, &output
		err = command.Run()
		cancel()
		err = errors.Join(err, loader.Close(), target.Close())
		if err != nil || output.Len() == 0 || output.Len() > MaxBytes {
			return errors.Join(ErrInventoryUnsafe, err)
		}
		seen := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(string(output.Bytes())), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "linux-vdso.so.1" {
				continue
			}
			var name string
			if len(fields) == 4 && fields[1] == "=>" {
				name = fields[2]
				// The qualified loader reports its own inherited descriptor.
				// Accept only our exact retained FD and its qualified ELF
				// interpreter name, never an arbitrary procfs library path.
				if name == "/proc/self/fd/3" && q.canonicalLibrary(fields[0]) == sshQualifiedLoader {
					name = sshQualifiedLoader
				}
			} else if len(fields) == 2 && strings.HasPrefix(fields[0], "/") {
				name = fields[0]
			} else {
				return ErrInventoryUnsafe
			}
			name = q.canonicalLibrary(name)
			if _, ok := q.manifest.Files[name]; !ok || seen[name] {
				return ErrInventoryUnsafe
			}
			seen[name] = true
		}
		if !seen[sshQualifiedLoader] || !seen[sshQualifiedLibc] {
			return ErrInventoryUnsafe
		}
		if err := errors.Join(ctx.Err(), q.check()); err != nil {
			return err
		}
	}
	return nil
}

func (q *sshQualifiedBuild) canonicalLibrary(name string) string {
	for i := 0; i < 4; i++ {
		changed := false
		for prefix, target := range q.manifest.Aliases {
			if name == prefix || strings.HasPrefix(name, prefix+"/") {
				if !strings.HasPrefix(target, "/") {
					target = path.Join(path.Dir(prefix), target)
				}
				name = path.Clean(target + strings.TrimPrefix(name, prefix))
				changed = true
				break
			}
		}
		if !changed {
			return name
		}
	}
	return ""
}

func qualifySSHEnvironment(values []string) error {
	if len(values) == 0 || len(values) > 128 {
		return ErrInventoryBounds
	}
	seen := map[string]bool{}
	for _, entry := range values {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || seen[name] || len(entry) > 4096 || strings.ContainsAny(entry, "\x00\r\n") {
			return ErrInventoryUnsafe
		}
		seen[name] = true
		switch name {
		case "LANG", "LC_ALL":
			if value != "C" && value != "C.UTF-8" && value != "C.utf8" {
				return fmt.Errorf("qualified SSH environment field %s has an unsupported value: %w", name, ErrInventoryUnsafe)
			}
		case "PATH":
			if value != "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" && value != "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games" && value != "/usr/bin:/bin" {
				return fmt.Errorf("qualified SSH environment field %s has an unsupported value: %w", name, ErrInventoryUnsafe)
			}
		case "USER", "LOGNAME":
			if value != "root" {
				return fmt.Errorf("qualified SSH environment field %s has an unsupported value: %w", name, ErrInventoryUnsafe)
			}
		case "HOME":
			if value != "/root" {
				return fmt.Errorf("qualified SSH environment field %s has an unsupported value: %w", name, ErrInventoryUnsafe)
			}
		case "SHELL":
			if value != "/bin/bash" && value != "/bin/sh" {
				return fmt.Errorf("qualified SSH environment field %s has an unsupported value: %w", name, ErrInventoryUnsafe)
			}
		case "OPTIONS", "SSHD_OPTS":
			if value != "" {
				return fmt.Errorf("qualified SSH environment field %s has an unsupported value: %w", name, ErrInventoryUnsafe)
			}
		case "RUNTIME_DIRECTORY":
			// systemd exports this for the fixed RuntimeDirectory=sshd unit.
			// The qualified OpenSSH source does not consume it as policy or
			// executable selection; no alternate directory list is accepted.
			if value != "/run/sshd" {
				return fmt.Errorf("qualified SSH environment field %s has an unsupported value: %w", name, ErrInventoryUnsafe)
			}
		case "INVOCATION_ID":
			if len(value) != 32 || strings.Trim(value, "0123456789abcdef") != "" {
				return fmt.Errorf("qualified SSH environment field %s has an unsupported value: %w", name, ErrInventoryUnsafe)
			}
		case "JOURNAL_STREAM", "SYSTEMD_EXEC_PID", "MEMORY_PRESSURE_WATCH", "MEMORY_PRESSURE_WRITE":
			if value == "" {
				return fmt.Errorf("qualified SSH environment field %s has an unsupported value: %w", name, ErrInventoryUnsafe)
			}
		default:
			return errors.New("retained SSH environment is outside the qualified stock subset")
		}
	}
	return nil
}
