//go:build linux

package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syswarden-core/config"
	"time"

	"golang.org/x/sys/unix"
)

const originalSyslogSchema = "syswarden-original-syslog-v1"
const maximumSyslogEventAge = 30 * time.Second

var errManagedSyslogInspection = errors.New("managed syslog process inspection failed")

// Only failed inspection of the manager-selected process triggers this local
// diagnostic. Arbitrary source messages and ordinary source refusals cannot
// supply its contents or cause one log entry per datagram.
func (server *UDSServer) shouldReportRelayFailure(err error, now time.Time) bool {
	if !errors.Is(err, errManagedSyslogInspection) {
		return false
	}
	server.relayMu.Lock()
	defer server.relayMu.Unlock()
	if now.Before(server.relayNextDiagnostic) {
		return false
	}
	server.relayNextDiagnostic = now.Add(time.Minute)
	return true
}

type originalSyslogEvent struct {
	Schema     string `json:"schema"`
	Source     string `json:"source"`
	Executable string `json:"executable"`
	UID        string `json:"uid"`
	PID        string `json:"pid"`
	Received   string `json:"received"`
	Message    string `json:"message"`
}

// This decoder is reached only after kernel credentials and the actual relay
// executable were attested. An otherwise valid JSON message is not authority.
func decodeOriginalSyslogEvent(wire []byte, grants map[string]uint32, now time.Time) (originalSyslogEvent, error) {
	var event originalSyslogEvent
	if len(wire) == 0 || len(wire) > maxWAAPLogLineBytes+2 || len(grants) == 0 {
		return event, errors.New("original syslog authority is absent or excessive")
	}
	if err := rejectHADuplicateJSONKeys(wire); err != nil {
		return event, err
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&event); err != nil {
		return event, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return event, errors.New("trailing syslog envelope data")
	}
	if event.Schema != originalSyslogSchema || event.Source != "imjournal" && event.Source != "imuxsock" || len(event.Message) == 0 || len(event.Message) > maxWAAPLogLineBytes {
		return event, errors.New("unsupported original syslog envelope")
	}
	expected, selected := grants[event.Executable]
	uid, uidErr := strconv.ParseUint(event.UID, 10, 32)
	pid, pidErr := strconv.ParseUint(event.PID, 10, 31)
	received, timeErr := strconv.ParseInt(event.Received, 10, 64)
	if !selected || uidErr != nil || uid != uint64(expected) || strconv.FormatUint(uid, 10) != event.UID || pidErr != nil || pid == 0 || strconv.FormatUint(pid, 10) != event.PID || timeErr != nil || received <= 0 || strconv.FormatInt(received, 10) != event.Received {
		return event, errors.New("syslog source does not match its exact executable and UID grant")
	}
	age := now.Sub(time.Unix(received, 0))
	if age < -2*time.Second || age > maximumSyslogEventAge {
		return event, errors.New("syslog source observation is expired or in the future")
	}
	return event, nil
}

type udsRelayCustody struct {
	pid              int32
	pidfd            int
	process          *os.Root
	processDirectory *os.File
	executable       *os.File
	installed        *os.File
	identity         unix.Stat_t
}

func relayExecutableIdentity(file *os.File) (unix.Stat_t, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return stat, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0022 != 0 || stat.Mode&0111 == 0 || stat.Nlink != 1 || stat.Size <= 0 {
		return stat, errors.New("relay executable is not a protected root-owned native file")
	}
	return stat, nil
}

func sameRelayExecutable(left, right unix.Stat_t) bool {
	return left.Dev == right.Dev && left.Ino == right.Ino && left.Mode == right.Mode && left.Uid == right.Uid && left.Gid == right.Gid && left.Nlink == right.Nlink && left.Size == right.Size && left.Mtim == right.Mtim && left.Ctim == right.Ctim
}

// A root/syslog UID identifies the transport account only. Pin the sender's
// actual process and require the installed protected rsyslog executable too.
func captureUDSRelay(control []byte, flags int, allowed []uint32) (custody *udsRelayCustody, result error) {
	if !authorizedUDSCredentials(control, flags, allowed) {
		return nil, errors.New("unauthorized syslog relay credentials")
	}
	messages, err := unix.ParseSocketControlMessage(control)
	if err != nil || len(messages) != 1 {
		return nil, errors.New("ambiguous syslog relay credentials")
	}
	credentials, err := unix.ParseUnixCredentials(&messages[0])
	if err != nil || credentials.Pid <= 0 {
		return nil, errors.New("missing syslog relay PID")
	}
	custody = &udsRelayCustody{pidfd: -1, pid: credentials.Pid}
	defer func() {
		if result != nil {
			result = errors.Join(result, custody.Close())
			custody = nil
		}
	}()
	custody.pidfd, err = unix.PidfdOpen(int(credentials.Pid), 0)
	if err != nil {
		return custody, err
	}
	custody.process, err = os.OpenRoot("/proc/" + strconv.FormatInt(int64(credentials.Pid), 10))
	if err != nil {
		return custody, err
	}
	proc, err := custody.process.Open(".")
	if err != nil {
		return custody, err
	}
	var fs unix.Statfs_t
	statErr := unix.Fstatfs(int(proc.Fd()), &fs)
	custody.processDirectory = proc
	if statErr != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return custody, errors.New("syslog relay process is not attested procfs")
	}
	// The procfs exe magic link is intentionally resolved only for the pinned
	// kernel-credential PID; os.Root forbids this external magic link.
	custody.executable, err = custody.openExecutable()
	if err != nil {
		return custody, err
	}
	custody.identity, err = relayExecutableIdentity(custody.executable)
	if err != nil {
		return custody, err
	}
	resolved, err := filepath.EvalSymlinks("/usr/sbin/rsyslogd")
	if err != nil {
		return custody, err
	}
	for parent := filepath.Dir(resolved); ; parent = filepath.Dir(parent) {
		info, statErr := os.Lstat(parent)
		if statErr != nil {
			return custody, statErr
		}
		var metadata unix.Stat_t
		if err := unix.Lstat(parent, &metadata); err != nil || !info.IsDir() || metadata.Uid != 0 || metadata.Mode&0022 != 0 {
			return custody, errors.New("syslog relay executable ancestry is unprotected")
		}
		if parent == "/" {
			break
		}
	}
	fd, err := unix.Open(resolved, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return custody, err
	}
	custody.installed = os.NewFile(uintptr(fd), resolved)
	if err := custody.Revalidate(); err != nil {
		return custody, err
	}
	return custody, nil
}

func (custody *udsRelayCustody) openExecutable() (*os.File, error) {
	if custody == nil || custody.processDirectory == nil {
		return nil, errors.New("missing retained relay process directory")
	}
	// Resolve only the kernel-owned exe magic link in the pinned proc directory.
	// It intentionally escapes procfs; no user-controlled pathname is accepted.
	fd, err := unix.Openat(int(custody.processDirectory.Fd()), "exe", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "managed-syslog-executable"), nil
}

func (custody *udsRelayCustody) Revalidate() error {
	if custody == nil || custody.pidfd < 0 || custody.process == nil || custody.executable == nil || custody.installed == nil {
		return errors.New("missing syslog relay custody")
	}
	if custody.pidfd > 1<<31-1 {
		return errors.New("invalid relay process descriptor")
	}
	readiness := []unix.PollFd{{Fd: int32(custody.pidfd), Events: unix.POLLIN}}
	if ready, err := unix.Poll(readiness, 0); err != nil || ready != 0 {
		return errors.New("syslog relay process has exited")
	}
	if err := unix.PidfdSendSignal(custody.pidfd, 0, nil, 0); err != nil {
		return err
	}
	for _, file := range []*os.File{custody.executable, custody.installed} {
		stat, err := relayExecutableIdentity(file)
		if err != nil || !sameRelayExecutable(stat, custody.identity) {
			return errors.New("syslog relay executable changed")
		}
	}
	// Readlink from the retained proc directory also detects an exited process.
	current, err := custody.openExecutable()
	if err != nil {
		return err
	}
	identity, identityErr := relayExecutableIdentity(current)
	closeErr := current.Close()
	if identityErr != nil || closeErr != nil || !sameRelayExecutable(identity, custody.identity) {
		return errors.New("syslog relay executed a different image")
	}
	target, err := custody.process.Readlink("exe")
	if err != nil || target != custody.installed.Name() {
		return errors.New("syslog relay no longer executes the installed binary")
	}
	return nil
}

func (custody *udsRelayCustody) Close() error {
	if custody == nil {
		return nil
	}
	var failures []error
	for _, file := range []*os.File{custody.executable, custody.installed, custody.processDirectory} {
		if file != nil {
			failures = append(failures, file.Close())
		}
	}
	if custody.process != nil {
		failures = append(failures, custody.process.Close())
	}
	if custody.pidfd >= 0 {
		failures = append(failures, unix.Close(custody.pidfd))
		custody.pidfd = -1
	}
	return errors.Join(failures...)
}

// The protected service-manager PID prevents another process under the syslog
// account from running rsyslog with a forged input template. A pinned pidfd is
// retained until exit; a numeric PID cache alone would allow PID reuse.
func managedSyslogPID(ctx context.Context) (int32, error) {
	if info, err := os.Lstat("/run/systemd/system"); err == nil {
		if !info.IsDir() {
			return 0, errors.New("ambiguous systemd runtime")
		}
		resolved, err := filepath.EvalSymlinks("/usr/bin/systemctl")
		if err != nil {
			return 0, err
		}
		access := config.TrustedLogAccess{AuthorityUID: 0}
		parent, name, err := access.OpenParent(resolved)
		if err != nil {
			return 0, err
		}
		defer unix.Close(parent)
		fd, _, err := access.OpenFile(parent, name)
		if err != nil {
			return 0, err
		}
		defer unix.Close(fd)
		bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		command := exec.CommandContext(bounded, "/usr/bin/systemctl", "show", "rsyslog.service", "--property=MainPID", "--value")
		command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		raw, err := command.Output()
		if err != nil {
			return 0, err
		}
		return parseManagedSyslogPID(raw)
	} else if !os.IsNotExist(err) {
		return 0, err
	}
	access := config.TrustedLogAccess{AuthorityUID: 0}
	parent, name, err := access.OpenParent("/run/rsyslogd.pid")
	if err != nil {
		return 0, err
	}
	defer unix.Close(parent)
	fd, _, err := access.OpenFile(parent, name)
	if err != nil {
		return 0, err
	}
	file := os.NewFile(uintptr(fd), "/run/rsyslogd.pid")
	raw, readErr := io.ReadAll(io.LimitReader(file, 33))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(raw) > 32 {
		return 0, errors.New("unreadable or excessive managed syslog PID")
	}
	return parseManagedSyslogPID(raw)
}

func parseManagedSyslogPID(raw []byte) (int32, error) {
	text := strings.TrimSuffix(string(raw), "\n")
	value, err := strconv.ParseInt(text, 10, 32)
	if err != nil || value <= 0 || strconv.FormatInt(value, 10) != text {
		return 0, errors.New("invalid managed syslog PID")
	}
	return int32(value), nil
}

func (server *UDSServer) processAuthenticatedDatagram(wire, control []byte, flags int) error {
	if server.nativeJournal {
		return errors.New("systemd original-producer records require the pinned local journal reader")
	}
	if len(server.trustedSyslogProducers) == 0 {
		return errors.New("no original syslog producer grant")
	}
	if !authorizedUDSCredentials(control, flags, server.producerUIDs) {
		return errors.New("unauthorized syslog relay account")
	}
	messages, err := unix.ParseSocketControlMessage(control)
	if err != nil || len(messages) != 1 {
		return errors.New("ambiguous relay credentials")
	}
	credentials, err := unix.ParseUnixCredentials(&messages[0])
	if err != nil {
		return err
	}
	server.relayMu.Lock()
	defer server.relayMu.Unlock()
	if server.relayCustody != nil && server.relayCustody.Revalidate() != nil {
		closeErr := server.relayCustody.Close()
		server.relayCustody = nil
		if closeErr != nil {
			return closeErr
		}
	}
	if server.relayCustody == nil {
		if time.Now().Before(server.relayNextRefresh) {
			return errors.New("syslog relay observation is pending")
		}
		server.relayNextRefresh = time.Now().Add(time.Second)
		expected, err := managedSyslogPID(server.ctx)
		if err != nil || expected != credentials.Pid {
			return errors.New("sender is not the managed syslog relay")
		}
		custody, err := captureUDSRelay(control, flags, server.producerUIDs)
		if err != nil {
			return errors.Join(errManagedSyslogInspection, err)
		}
		after, managerErr := managedSyslogPID(server.ctx)
		if managerErr != nil || after != expected || custody.Revalidate() != nil {
			return errors.Join(errors.New("managed syslog relay changed while captured"), custody.Close())
		}
		server.relayCustody = custody
	}
	if credentials.Pid != server.relayCustody.pid {
		return errors.New("sender is not the retained managed syslog process")
	}
	event, decodeErr := decodeOriginalSyslogEvent(wire, server.trustedSyslogProducers, time.Now())
	if err := errors.Join(decodeErr, server.relayCustody.Revalidate()); err != nil {
		return fmt.Errorf("original syslog producer was not authenticated: %w", err)
	}
	server.processLogLine(event.Message)
	return nil
}
