//go:build linux

// Package runtimecontrol verifies read-only replies from the actual core
// process. It never treats package-manager success as daemon consumption.
package runtimecontrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const socketPath = "/run/syswarden-control.sock"
const maximumExecutableBytes int64 = 512 << 20

// ExpectedPolicy is supplied by the independently retained activation and
// authenticated package owner. A received value can never approve itself.
type ExpectedPolicy struct {
	ApprovalSHA256   string
	PolicySHA256     string
	HostSHA256       string
	ExecutableSHA256 string
}

type loadedPolicy struct {
	CoreExecutableSHA256 string `json:"core_executable_sha256"`
	Schema               string `json:"schema"`
	ApprovalSHA256       string `json:"approval_sha256"`
	PolicySHA256         string `json:"policy_sha256"`
	HostSHA256           string `json:"host_sha256"`
	SettingsSHA256       string `json:"settings_sha256"`
}

// Receipt identifies one responding process and its immutable loaded policy.
// It does not attest another daemon, all asynchronous workers, or kernel rules.
type Receipt struct {
	PID              int    `json:"pid"`
	StartTicks       uint64 `json:"start_ticks"`
	ExecutableSHA256 string `json:"executable_sha256"`
	ApprovalSHA256   string `json:"approval_sha256"`
	PolicySHA256     string `json:"policy_sha256"`
	HostSHA256       string `json:"host_sha256"`
	SettingsSHA256   string `json:"settings_sha256"`
}

func validDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	raw, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(raw) == value
}

// ObserveLoadedPolicy requires a fresh challenge response from a root core
// whose executable bytes independently match the retained expected candidate.
func ObserveLoadedPolicy(ctx context.Context, expected ExpectedPolicy) (Receipt, error) {
	return observeLoadedPolicyAt(ctx, socketPath, 0, expected)
}

func observeLoadedPolicyAt(ctx context.Context, path string, uid int, expected ExpectedPolicy) (result Receipt, resultErr error) {
	if ctx == nil || uid < 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		!validDigest(expected.ApprovalSHA256) || !validDigest(expected.PolicySHA256) ||
		!validDigest(expected.HostSHA256) || !validDigest(expected.ExecutableSHA256) {
		return result, errors.New("loaded-policy query requires exact independent expected identities")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	parent := filepath.Dir(path)
	beforeParent, err := os.Lstat(parent)
	if err != nil {
		return result, err
	}
	if !secureOwner(beforeParent, uid) || !beforeParent.IsDir() || beforeParent.Mode().Perm()&0022 != 0 {
		return result, errors.New("runtime control parent is not a protected real directory")
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()
	openedParent, err := root.Stat(".")
	if err != nil || !os.SameFile(beforeParent, openedParent) {
		return result, errors.New("runtime control parent changed while opening")
	}
	before, err := root.Lstat(filepath.Base(path))
	if err != nil || !secureSocket(before, uid) {
		return result, errors.New("runtime control endpoint is not a private owner socket")
	}
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, conn.Close()) }()
	stream, ok := conn.(*net.UnixConn)
	if !ok {
		return result, errors.New("unexpected runtime control transport")
	}
	deadline := time.Now().Add(10 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return result, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	peer, err := peerCredentials(stream)
	if err != nil || peer == nil || int64(peer.Uid) != int64(uid) || peer.Pid <= 0 {
		return result, errors.New("core peer identity is not authorized")
	}
	process, err := pinProcess(int(peer.Pid), uid, expected.ExecutableSHA256)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, process.close()) }()
	verifyEndpoint := func() error {
		now, e := root.Lstat(filepath.Base(path))
		p, pe := os.Lstat(parent)
		if e != nil || pe != nil || !secureSocket(now, uid) || !os.SameFile(before, now) || !os.SameFile(beforeParent, p) || !secureOwner(p, uid) || p.Mode().Perm()&0022 != 0 {
			return errors.New("runtime control endpoint was substituted")
		}
		return process.revalidate()
	}
	if err := verifyEndpoint(); err != nil {
		return result, err
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return result, err
	}
	challenge := hex.EncodeToString(nonce)
	request := struct {
		Version   int    `json:"version"`
		Action    string `json:"action"`
		Challenge string `json:"challenge"`
	}{2, "loaded-policy", challenge}
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return result, err
	}
	if err := stream.CloseWrite(); err != nil {
		return result, err
	}
	raw, err := io.ReadAll(io.LimitReader(conn, 4097))
	if err != nil || len(raw) == 0 || len(raw) > 4096 {
		return result, errors.New("loaded-policy reply is absent or exceeds bounds")
	}
	policy, err := decodeReply(raw, challenge, expected)
	if err != nil {
		return result, err
	}
	if err := verifyEndpoint(); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	return Receipt{PID: int(peer.Pid), StartTicks: process.start, ExecutableSHA256: expected.ExecutableSHA256,
		ApprovalSHA256: policy.ApprovalSHA256, PolicySHA256: policy.PolicySHA256, HostSHA256: policy.HostSHA256, SettingsSHA256: policy.SettingsSHA256}, nil
}

func secureOwner(info os.FileInfo, uid int) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(uid) && info.Mode()&os.ModeSymlink == 0
}

func secureSocket(info os.FileInfo, uid int) bool {
	if !secureOwner(info, uid) {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1 && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == 0600
}

func peerCredentials(conn *net.UnixConn) (*unix.Ucred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var peer *unix.Ucred
	var pe error
	err = raw.Control(func(fd uintptr) { peer, pe = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	return peer, errors.Join(err, pe)
}

type pinnedProcess struct {
	pidfd      int
	directory  *os.File
	executable *os.File
	identity   os.FileInfo
	start      uint64
	digest     string
}

func pinProcess(pid, uid int, expected string) (_ *pinnedProcess, resultErr error) {
	p := &pinnedProcess{pidfd: -1, digest: expected}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, p.close())
		}
	}()
	var err error
	p.pidfd, err = unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, err
	}
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, proc.Close()) }()
	p.directory, err = proc.Open(strconv.Itoa(pid))
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(p.directory.Fd()), &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, errors.New("runtime identity requires native procfs")
	}
	p.start, err = processStart(p.directory)
	if err != nil {
		return nil, err
	}
	// This fixed procfs magic link intentionally resolves the pinned peer's
	// executable. It is never a caller-selected filesystem path.
	fd, err := unix.Openat(int(p.directory.Fd()), "exe", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	p.executable = os.NewFile(uintptr(fd), "core-executable")
	p.identity, err = p.executable.Stat()
	if err != nil || !secureOwner(p.identity, uid) || !p.identity.Mode().IsRegular() || p.identity.Mode().Perm()&0022 != 0 || p.identity.Mode().Perm()&0111 == 0 || p.identity.Size() <= 0 || p.identity.Size() > maximumExecutableBytes {
		return nil, errors.New("runtime executable is not an owner-controlled regular binary")
	}
	if err := p.revalidate(); err != nil {
		return nil, err
	}
	return p, nil
}

func processStart(directory *os.File) (uint64, error) {
	fd, err := unix.Openat(int(directory.Fd()), "stat", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return 0, err
	}
	file := os.NewFile(uintptr(fd), "core-process-stat")
	raw, readErr := io.ReadAll(io.LimitReader(file, 8193))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(raw) > 8192 {
		return 0, errors.New("runtime process identity cannot be read")
	}
	end := bytes.LastIndexByte(raw, ')')
	if end < 0 {
		return 0, errors.New("runtime process identity is malformed")
	}
	fields := strings.Fields(string(raw[end+1:]))
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return 0, errors.New("runtime process is absent or exiting")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || ticks == 0 {
		return 0, errors.New("runtime process start identity is invalid")
	}
	return ticks, nil
}

func (p *pinnedProcess) revalidate() error {
	if err := unix.PidfdSendSignal(p.pidfd, 0, nil, 0); err != nil {
		return errors.New("runtime process exited during observation")
	}
	start, err := processStart(p.directory)
	if err != nil || start != p.start {
		return errors.New("runtime process generation changed")
	}
	current, err := p.executable.Stat()
	if err != nil || !sameExecutable(p.identity, current) {
		return errors.New("runtime executable changed during observation")
	}
	if _, err := p.executable.Seek(0, io.SeekStart); err != nil {
		return err
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(p.executable, maximumExecutableBytes+1))
	if err != nil || n != p.identity.Size() || hex.EncodeToString(hash.Sum(nil)) != p.digest {
		return errors.New("running core does not match the authenticated candidate executable")
	}
	after, err := p.executable.Stat()
	if err != nil || !sameExecutable(p.identity, after) {
		return errors.New("runtime executable changed while hashing")
	}
	fd, err := unix.Openat(int(p.directory.Fd()), "exe", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	now := os.NewFile(uintptr(fd), "current-core-executable")
	info, statErr := now.Stat()
	closeErr := now.Close()
	if statErr != nil || closeErr != nil || !sameExecutable(p.identity, info) {
		return errors.New("runtime re-executed another image")
	}
	if err := unix.PidfdSendSignal(p.pidfd, 0, nil, 0); err != nil {
		return errors.New("runtime process exited before observation completed")
	}
	return nil
}

func sameExecutable(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Dev == y.Dev && x.Ino == y.Ino && x.Mode == y.Mode && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && x.Size == y.Size && x.Mtim == y.Mtim && x.Ctim == y.Ctim
}

func (p *pinnedProcess) close() error {
	var err error
	if p.executable != nil {
		err = errors.Join(err, p.executable.Close())
		p.executable = nil
	}
	if p.directory != nil {
		err = errors.Join(err, p.directory.Close())
		p.directory = nil
	}
	if p.pidfd >= 0 {
		err = errors.Join(err, unix.Close(p.pidfd))
		p.pidfd = -1
	}
	return err
}

func decodeReply(raw []byte, challenge string, expected ExpectedPolicy) (loadedPolicy, error) {
	var empty loadedPolicy
	if err := uniqueJSON(json.NewDecoder(bytes.NewReader(raw)), 0); err != nil {
		return empty, err
	}
	var response struct {
		Version   int           `json:"version"`
		OK        *bool         `json:"ok"`
		Error     string        `json:"error,omitempty"`
		Challenge string        `json:"challenge"`
		Policy    *loadedPolicy `json:"loaded_policy,omitempty"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		return empty, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return empty, errors.New("loaded-policy response contains trailing data")
	}
	if response.Version != 2 || response.OK == nil || !*response.OK || response.Error != "" || response.Challenge != challenge || response.Policy == nil {
		return empty, errors.New("core did not attest the requested loaded policy")
	}
	p := *response.Policy
	if p.CoreExecutableSHA256 != expected.ExecutableSHA256 || p.Schema != "syswarden-core-loaded-policy-v2" || p.ApprovalSHA256 != expected.ApprovalSHA256 || p.PolicySHA256 != expected.PolicySHA256 || p.HostSHA256 != expected.HostSHA256 || !validDigest(p.SettingsSHA256) {
		return empty, errors.New("core consumed a different approved policy")
	}
	return p, nil
}

func uniqueJSON(d *json.Decoder, depth int) error {
	if depth > 8 {
		return errors.New("loaded-policy JSON nesting exceeds bounds")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	if delim != '{' && delim != '[' {
		return errors.New("invalid loaded-policy JSON delimiter")
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return errors.New("duplicate loaded-policy JSON field")
			}
			seen[name] = true
		}
		if err := uniqueJSON(d, depth+1); err != nil {
			return err
		}
	}
	last, err := d.Token()
	if err != nil {
		return err
	}
	if delim == '{' && last != json.Delim('}') || delim == '[' && last != json.Delim(']') {
		return fmt.Errorf("invalid loaded-policy JSON closure")
	}
	return nil
}
