//go:build linux && amd64

package wazuhagent

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"syswarden-cli/config"

	"golang.org/x/sys/unix"
)

// GuardArgument is recognized before Cobra. A direct invocation has neither
// the sealed input nor the private live parent channel needed for dispatch.
const GuardArgument = "__syswarden-wazuh-first-install-v1"

var errGuard = errors.New("Wazuh native lock or handoff failed, inspect the private request before recovery")

// Both confirmations use the installer's last accepted wall time and check
// the same deadline. A backward step during lock inspection must invalidate
// authorization even when the clock remains ahead of the initial review.
func confirmNativeLock(confirm func() error, ownsLock func() bool) error {
	if err := confirm(); err != nil {
		return err
	}
	if !ownsLock() {
		return errGuard
	}
	return confirm()
}

func transact(ctx context.Context, plan review, archive *os.File, confirm func() error) error {
	if ctx.Err() != nil || !sealed(archive) || confirm == nil {
		return errGuard
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return errGuard
	}
	parent := os.NewFile(uintptr(pair[0]), "coordinator")
	child := os.NewFile(uintptr(pair[1]), "guard")
	defer func() { _ = parent.Close() }()
	cmd := exec.Command("/proc/self/exe", GuardArgument)
	cmd.Dir = "/"
	cmd.Env = nativeEnvironment()
	cmd.ExtraFiles = []*os.File{archive, child}
	if err = cmd.Start(); err != nil {
		_ = child.Close()
		return errGuard
	}
	_ = child.Close()
	// Until permission is sent, closing our endpoint makes dispatch impossible.
	// Afterwards the package tool must be allowed to finish, including on cancel.
	authorized := func() bool {
		if !awaitReady(ctx, pair[0]) {
			return false
		}
		var ready [65]byte
		n, err := parent.Read(ready[:])
		raw, digest, encodeErr := plan.encode()
		if err != nil || encodeErr != nil || string(ready[:n]) != digest {
			return false
		}
		ownsLock := func() bool { return guardOwnsLock(plan.Family, cmd.Process.Pid) }
		if confirmNativeLock(confirm, ownsLock) != nil || ctx.Err() != nil {
			return false
		}
		written, err := parent.Write(raw)
		return err == nil && written == len(raw)
	}()
	_ = parent.Close()
	if !authorized {
		// No complete authorization packet was sent. Never interrupt the
		// package tool once that one-way boundary has been crossed.
		_ = cmd.Process.Kill()
	}
	if err := cmd.Wait(); err != nil || !authorized {
		return errGuard
	}
	return nil
}

// The same process holds the native POSIX lock across exec. A second manager
// cannot insert an older agent between the last absence check and handoff.
// The native tool still performs its usual lock acquisition and verification.
func openNativeLock(family string) (*os.File, error) {
	var path string
	switch family {
	case "deb":
		path = "/var/lib/dpkg/lock-frontend"
	case "rpm":
		path = "/usr/lib/sysimage/rpm/.rpm.lock"
	default:
		return nil, errGuard
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDWR | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, errGuard
	}
	f := os.NewFile(uintptr(fd), path)
	if !sameLock(f) {
		_ = f.Close()
		return nil, errGuard
	}
	return f, nil
}

func sameLock(f *os.File) bool {
	var st, named unix.Stat_t
	return unix.Fstat(int(f.Fd()), &st) == nil && st.Uid == 0 && st.Nlink == 1 && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0022 == 0 &&
		unix.Lstat(f.Name(), &named) == nil && named.Dev == st.Dev && named.Ino == st.Ino && named.Mode == st.Mode
}

func guardOwnsLock(family string, pid int) bool {
	f, err := openNativeLock(family)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	query := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	return unix.FcntlFlock(f.Fd(), unix.F_GETLK, &query) == nil && query.Type == unix.F_WRLCK && int(query.Pid) == pid && query.Start == 0 && query.Len == 0 && sameLock(f)
}

func lockNative(family string) (*os.File, error) {
	f, err := openNativeLock(family)
	if err != nil {
		return nil, errGuard
	}
	lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	if unix.FcntlFlock(f.Fd(), unix.F_SETLK, &lock) != nil || !sameLock(f) {
		_ = f.Close()
		return nil, errGuard
	}
	return f, nil
}

func awaitReady(ctx context.Context, fd int) bool {
	if fd < 0 || fd > 1<<31-1 {
		return false
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	until := time.Now().Add(40 * time.Second)
	for ctx.Err() == nil && time.Now().Before(until) {
		n, err := unix.Poll(poll, 150)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false
		}
		if n > 0 {
			return poll[0].Revents == unix.POLLIN
		}
	}
	return false
}

func trustedParent(fd int) bool {
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || peer.Uid != 0 || peer.Pid <= 1 || int(peer.Pid) != os.Getppid() {
		return false
	}
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || kind != unix.SOCK_SEQPACKET {
		return false
	}
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return false
	}
	other, err := os.Stat(fmt.Sprintf("/proc/%d/exe", peer.Pid))
	return err == nil && os.SameFile(self, other)
}

func authorizedReply(channel int, raw []byte, parent int) bool {
	var answer [4097]byte
	control := make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	n, oob, flags, _, err := unix.Recvmsg(channel, answer[:], control, unix.MSG_CMSG_CLOEXEC)
	if err != nil || n != len(raw) || n == 0 || flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 || !bytes.Equal(answer[:n], raw) {
		return false
	}
	msgs, err := unix.ParseSocketControlMessage(control[:oob])
	if err != nil || len(msgs) != 1 {
		return false
	}
	cred, err := unix.ParseUnixCredentials(&msgs[0])
	return err == nil && int(cred.Pid) == parent && cred.Uid == 0
}

// The original directory may have been renamed while the child waited for
// authorization. Reopen the trusted path and check both entries there.
func dispatchStageCurrent(dir *os.File, intent *recoveryRecord, raw []byte, reopen func() (*os.File, error)) bool {
	active, err := reopen()
	if err != nil {
		return false
	}
	held, heldErr := dir.Stat()
	named, namedErr := active.Stat()
	valid := heldErr == nil && namedErr == nil && os.SameFile(held, named) &&
		intent.matches(active, raw) && !recorded(active, outcomeName)
	return active.Close() == nil && valid
}

// The native lock cannot exclude a late unit alias or restored agent tree.
func dispatchInputsCurrent(ctx context.Context, probe hostProbe, root string, owner int, dir *os.File, intent *recoveryRecord, raw []byte,
	reopen func() (*os.File, error)) bool {
	return probe.checkAgentServices(ctx, root, owner) == nil &&
		dispatchStageCurrent(dir, intent, raw, reopen)
}

// The parent retains its publication lease. Observe its original absence
// witness without trying to acquire a second exclusive lease in the guard.
func observeDispatchAbsence(ctx context.Context, policy *config.ActivationPolicy) (string, error) {
	absence, err := policy.ObserveActivationAbsent(ctx)
	if err != nil {
		return "", errGuard
	}
	return absence.SHA256(), errors.Join(absence.Revalidate(ctx), absence.Close())
}

// Re-read the complete policy after the final service query. A restore
// during that query must not borrow the parent's earlier authorization.
// Never return source contents or validation diagnostics to the coordinator.
func dispatchPolicyCurrent(ctx context.Context, root string, scope Scope, observe func(context.Context, *config.ActivationPolicy) (string, error)) bool {
	policy, err := config.CaptureActivationPolicy(ctx, root)
	if err != nil {
		return false
	}
	current := policy.Review()
	if current.Digest != scope.Policy || current.UnknownKeyCount != 0 || current.DeprecatedKeyCount != 0 {
		return false
	}
	host, err := policy.HostSHA256()
	if err != nil || host != scope.Host {
		return false
	}
	selected, err := policy.Configuration(ctx)
	if err != nil || !selected.EnableWazuh || !selected.WazuhInstallAgent || selected.WazuhAgentVersion != config.ApprovedWazuhAgentVersion {
		return false
	}
	absence, err := observe(ctx, policy)
	return err == nil && absence == scope.Absence && policy.Revalidate(ctx) == nil
}

// Only the final native process needs the approved archive descriptor.
// Neither the archive nor the private reply socket belongs in an inventory
// query, including the manager check made after the parent replies.
func isolateGuardInputs(archive, channel uintptr) bool {
	for _, fd := range []uintptr{archive, channel} {
		if _, err := unix.FcntlInt(fd, unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			return false
		}
	}
	return true
}

// Hold the inventory observation across the guard's package query,
// authorization and final service, account and policy checks. A package
// lock cannot prevent a private restore or a replacement of the database.
type dispatchInventory struct {
	family            string
	database, updates fileIdentity
}

func (p hostProbe) dispatchInventory(family string) (dispatchInventory, bool) {
	var database string
	var updates fileIdentity
	switch family {
	case "deb":
		database = debDatabase
		var ok bool
		updates, ok = p.trustedIdentity(debUpdates, unix.S_IFDIR)
		if !ok {
			return dispatchInventory{}, false
		}
	case "rpm":
		database = rpmDatabase
	default:
		return dispatchInventory{}, false
	}
	db, ok := p.trustedIdentity(database, unix.S_IFREG)
	if !ok {
		return dispatchInventory{}, false
	}
	return dispatchInventory{family, db, updates}, true
}

func (before dispatchInventory) current(p hostProbe) bool {
	after, ok := p.dispatchInventory(before.family)
	return ok && after == before
}

// RunGuard accepts no paths, commands or approval from argv or environment.
// Recompute the private request under exclusion and require the parent that
// holds the activation lease to confirm it over this invocation's socket.
func RunGuard() error {
	const channel = 4
	if os.Geteuid() != 0 || os.Getuid() != 0 || !trustedParent(channel) {
		return errGuard
	}
	if !isolateGuardInputs(3, channel) {
		return errGuard
	}
	if unix.SetsockoptInt(channel, unix.SOL_SOCKET, unix.SO_PASSCRED, 1) != nil {
		return errGuard
	}
	if unix.SetsockoptTimeval(channel, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 40}) != nil {
		return errGuard
	}
	dir, err := openStage()
	if err != nil {
		return errGuard
	}
	defer func() { _ = dir.Close() }()
	intent, err := openRecord(dir, intentName)
	if err != nil {
		return errGuard
	}
	defer func() { _ = intent.file.Close() }()
	raw, err := intent.read(dir)
	var request review
	if err != nil || json.Unmarshal(raw, &request) != nil || recorded(dir, outcomeName) {
		return errGuard
	}
	item, err := approved(request.Family)
	if err != nil || item != request.Archive {
		return errGuard
	}
	archive := os.NewFile(3, "verified-agent")
	defer func() { _ = archive.Close() }()
	if !sealed(archive) {
		return errGuard
	}
	hash := sha512.New()
	length, err := io.Copy(hash, io.LimitReader(archive, item.Bytes+1))
	if err != nil || length != item.Bytes || hex.EncodeToString(hash.Sum(nil)) != item.SHA512 {
		return errGuard
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lock, err := lockNative(request.Family)
	if err != nil {
		return errGuard
	}
	defer func() { _ = lock.Close() }()
	probe := hostProbe{lstat: unix.Lstat, run: (*exec.Cmd).Run}
	inventory, ok := probe.dispatchInventory(request.Family)
	if !ok {
		return errGuard
	}
	observed, err := InspectHost(ctx)
	if err != nil || checkPristine(ctx, request.Family) != nil {
		return errGuard
	}
	reviewedAt := time.Now()
	expected, err := makeReview(request.Scope, observed, reviewedAt)
	if err != nil || expected != request {
		return errGuard
	}
	canonical, digest, err := expected.encode()
	if err != nil || !bytes.Equal(canonical, raw) {
		return errGuard
	}
	cmd, err := nativeCommand(ctx, request.Family, archive, false)
	if err != nil {
		return errGuard
	}
	manager, trusted := probe.trustedIdentity(cmd.Path, unix.S_IFREG)
	if !trusted || !inventory.current(probe) {
		return errGuard
	}
	if n, err := unix.Write(channel, []byte(digest)); err != nil || n != len(digest) {
		return errGuard
	}
	if !authorizedReply(channel, raw, os.Getppid()) || !trustedParent(channel) ||
		!dispatchInputsCurrent(ctx, probe, "/", 0, dir, intent, raw, openStage) ||
		!probe.verifyAgentAccounts(ctx, systemAccounts(), func() bool {
			return dispatchPolicyCurrent(ctx, "/etc/syswarden/config", request.Scope, observeDispatchAbsence)
		}) ||
		!dispatchStageCurrent(dir, intent, raw, openStage) || !sameLock(lock) || !trustedParent(channel) ||
		!probe.unchangedFile(cmd.Path, manager) || !inventory.current(probe) {
		return errGuard
	}
	// Pass only the archive and native lock from the guard to the manager.
	if _, err = unix.FcntlInt(archive.Fd(), unix.F_SETFD, 0); err != nil {
		return errGuard
	}
	if _, err = unix.FcntlInt(lock.Fd(), unix.F_SETFD, 0); err != nil {
		return errGuard
	}
	if ctx.Err() != nil || !request.currentSince(reviewedAt, time.Now()) {
		return errGuard
	}
	if request.Family == "deb" {
		return unix.Exec("/usr/bin/dpkg", cmd.Args, cmd.Env)
	}
	return unix.Exec("/usr/bin/rpm", cmd.Args, cmd.Env)
}
