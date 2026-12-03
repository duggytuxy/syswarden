//go:build linux && amd64

package system

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const apkRemovalDispatchPacketLimit = 128 << 10

// The control socket is inherited from the original launcher. Every packet
// carries kernel sender credentials; SO_PEERCRED alone describes the process
// that created a socketpair and cannot authenticate a later child sender.
func newAPKRemovalDispatchSocketPair() (left, right *os.File, result error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	left = os.NewFile(uintptr(fds[0]), "apk-removal-original-control")
	right = os.NewFile(uintptr(fds[1]), "apk-removal-original-child-control")
	for _, fd := range fds {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
			return nil, nil, errors.Join(err, left.Close(), right.Close())
		}
	}
	return left, right, nil
}

func apkRemovalDispatchChallenge() (string, error) {
	var value [32]byte
	if _, err := io.ReadFull(rand.Reader, value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

func waitAPKRemovalDispatchSocket(ctx context.Context, socket *os.File, events int16) error {
	if ctx == nil || socket == nil || socket.Fd() > 1<<31-1 {
		return errors.New("APK removal control requires its original descriptor and bounded context")
	}
	deadline, bounded := ctx.Deadline()
	if !bounded {
		return errors.New("APK removal control requires a finite deadline")
	}
	fd, err := attestAPKRemovalKeeperSocket(socket, true)
	if err != nil {
		return err
	}
	entry, err := apkRemovalPollFD(fd, events)
	if err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return context.DeadlineExceeded
		}
		wait := min(20*time.Millisecond, remaining)
		milliseconds := int((wait + time.Millisecond - 1) / time.Millisecond)
		poll := []unix.PollFd{entry}
		count, err := unix.Poll(poll, milliseconds)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if count == 0 {
			continue
		}
		if poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return errors.New("APK removal original control peer was lost")
		}
		if poll[0].Revents&events == events {
			return nil
		}
		return errors.New("APK removal control returned an unexpected readiness event")
	}
}

func sendAPKRemovalDispatchPacket(ctx context.Context, socket *os.File, raw []byte, files []*os.File) error {
	_, err := sendAPKRemovalDispatchPacketOutcome(ctx, socket, raw, files)
	return err
}

// A successful atomic send remains delivered even if its deadline expires
// immediately afterward. Original protocol owners use this fact to avoid
// replaying abort or finish control when only the response wait needs retry.
func sendAPKRemovalDispatchPacketOutcome(ctx context.Context, socket *os.File, raw []byte, files []*os.File) (bool, error) {
	if len(raw) == 0 || len(raw) > apkRemovalDispatchPacketLimit || len(files) > 8 {
		return false, errors.New("APK removal control packet exceeds its fixed bound")
	}
	fd, err := attestAPKRemovalKeeperSocket(socket, true)
	if err != nil {
		return false, err
	}
	var ancillary []byte
	if len(files) != 0 {
		fds := make([]int, len(files))
		for i, file := range files {
			if file == nil || file.Fd() > 1<<31-1 {
				return false, errors.New("APK removal control lost an original descriptor")
			}
			fds[i] = int(file.Fd())
		}
		ancillary = unix.UnixRights(fds...)
	}
	for {
		if err := waitAPKRemovalDispatchSocket(ctx, socket, unix.POLLOUT); err != nil {
			return false, err
		}
		n, err := unix.SendmsgN(fd, raw, ancillary, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n != len(raw) {
			return n > 0, errors.Join(errors.New("APK removal control packet was not sent atomically"), err)
		}
		return true, ctx.Err()
	}
}

type apkRemovalDispatchReceived struct {
	raw         []byte
	credentials unix.Ucred
	files       []*os.File
}

func (p *apkRemovalDispatchReceived) Close() error {
	if p == nil {
		return nil
	}
	var result error
	for _, file := range p.files {
		result = errors.Join(result, file.Close())
	}
	p.files = nil
	return result
}

func receiveAPKRemovalDispatchPacket(ctx context.Context, socket *os.File, expected apkNativeProcess, handle *os.File, descriptors int) (*apkRemovalDispatchReceived, error) {
	return receiveAPKRemovalDispatchPacketInventory(ctx, socket, expected, handle, []int{descriptors})
}

// Existing protocols retain their exact single descriptor count. Only an
// explicit phase that distinguishes schemas after receipt may supply more than
// one count; it must then enforce each schema's own count before any use.
func receiveAPKRemovalDispatchPacketInventory(ctx context.Context, socket *os.File, expected apkNativeProcess, handle *os.File, counts []int) (*apkRemovalDispatchReceived, error) {
	packet, _, err := receiveAPKRemovalDispatchPacketInventoryResult(ctx, socket, expected, handle, counts, false)
	return packet, err
}

// The original strict wrappers still close every refused reference. Only a
// phase owner that retains partial debt uses this outcome: consumed means one
// actual datagram was removed, while a non-nil packet additionally means its
// ancillary inventory and kernel credentials were admitted. A trailing peer or
// context failure retains that packet but never grants usable custody.
func receiveAPKRemovalDispatchPacketInventoryOutcome(ctx context.Context, socket *os.File, expected apkNativeProcess, handle *os.File, counts []int) (*apkRemovalDispatchReceived, bool, error) {
	return receiveAPKRemovalDispatchPacketInventoryResult(ctx, socket, expected, handle, counts, true)
}

func receiveAPKRemovalDispatchPacketInventoryResult(ctx context.Context, socket *os.File, expected apkNativeProcess, handle *os.File, counts []int, retainLateFailure bool) (received *apkRemovalDispatchReceived, consumed bool, result error) {
	allowed := [9]bool{}
	if len(counts) == 0 || len(counts) > 2 {
		return nil, false, errors.New("APK removal control descriptor role inventory is invalid")
	}
	for _, count := range counts {
		if count < 0 || count > 8 || allowed[count] {
			return nil, false, errors.New("APK removal control descriptor role count is invalid")
		}
		allowed[count] = true
	}
	if err := validateAPKRemovalProcessHandle(ctx, handle, expected); err != nil {
		return nil, false, err
	}
	if err := waitAPKRemovalDispatchSocket(ctx, socket, unix.POLLIN); err != nil {
		return nil, false, err
	}
	fd, err := attestAPKRemovalKeeperSocket(socket, true)
	if err != nil {
		return nil, false, err
	}
	raw := make([]byte, apkRemovalDispatchPacketLimit)
	ancillary := make([]byte, unix.CmsgSpace(8*4)+unix.CmsgSpace(unix.SizeofUcred))
	n, count, flags, _, err := unix.Recvmsg(fd, raw, ancillary, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return nil, false, err
	}
	p := &apkRemovalDispatchReceived{}
	defer func() {
		if result != nil && (!retainLateFailure || received == nil) {
			result = errors.Join(result, p.Close())
		}
	}()
	messages, err := unix.ParseSocketControlMessage(ancillary[:count])
	if err != nil {
		return nil, true, err
	}
	// Own all delivered descriptors before refusing any other ancillary input.
	rights := 0
	for _, message := range messages {
		if message.Header.Level == unix.SOL_SOCKET && message.Header.Type == unix.SCM_RIGHTS {
			fds, err := unix.ParseUnixRights(&message)
			if err != nil {
				return nil, true, err
			}
			rights++
			for _, fd := range fds {
				p.files = append(p.files, os.NewFile(uintptr(fd), "apk-removal-received-original"))
			}
		}
	}
	var credentials *unix.Ucred
	for _, message := range messages {
		if message.Header.Level != unix.SOL_SOCKET {
			return nil, true, errors.New("APK removal control ancillary level differs")
		}
		switch message.Header.Type {
		case unix.SCM_RIGHTS:
		case unix.SCM_CREDENTIALS:
			if credentials != nil {
				return nil, true, errors.New("APK removal control credentials are duplicated")
			}
			credentials, err = unix.ParseUnixCredentials(&message)
			if err != nil {
				return nil, true, err
			}
		default:
			return nil, true, errors.New("APK removal control ancillary type differs")
		}
	}
	wantRights := 0
	if len(p.files) != 0 {
		wantRights = 1
	}
	if n <= 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || rights != wantRights || len(p.files) > 8 || !allowed[len(p.files)] || credentials == nil || int(credentials.Pid) != expected.PID || int(credentials.Uid) != os.Geteuid() || int(credentials.Gid) != os.Getegid() {
		return nil, true, errors.New("APK removal control sender or descriptor inventory differs")
	}
	p.raw, p.credentials = raw[:n], *credentials
	if err := validateAPKRemovalProcessHandle(ctx, handle, expected); err != nil {
		if retainLateFailure {
			return p, true, err
		}
		return nil, true, err
	}
	return p, true, ctx.Err()
}
