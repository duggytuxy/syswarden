//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

type apkRemovalKeeperReady struct {
	Schema     string           `json:"schema"`
	PlanSHA256 string           `json:"plan_sha256"`
	Keeper     apkNativeProcess `json:"keeper"`
	Helper     apkNativeProcess `json:"helper"`
}

type apkRemovalKeeperHandoff struct {
	Helper      apkNativeProcess
	Credentials unix.Ucred
	PacketBytes int
	Handles     []*os.File
	// Set only after actual credential-bearing receipt and original pidfd
	// validation. These fields are not part of the wire or evidence schemas.
	preparation *apkRemovalKeeperPreparationClaim
}

// Shallow handoff copies share consumption and the immutable received values.
// This object is allocated only after actual SCM receipt has been validated.
type apkRemovalKeeperPreparationClaim struct {
	mu             sync.Mutex
	planSHA256     string
	keeper, helper apkNativeProcess
	handles        [3]*os.File
	used           bool
}

func (h *apkRemovalKeeperHandoff) Close() error {
	if h == nil {
		return nil
	}
	if h.preparation != nil {
		h.preparation.mu.Lock()
		defer h.preparation.mu.Unlock()
	}
	var result error
	for _, f := range h.Handles {
		result = errors.Join(result, f.Close())
	}
	h.Handles = nil
	return result
}

func attestAPKRemovalKeeperSocket(socket *os.File, credentials bool) (int, error) {
	if socket == nil || socket.Fd() > 1<<31-1 {
		return -1, errors.New("APK keeper control socket is absent")
	}
	fd := int(socket.Fd())
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || kind != unix.SOCK_SEQPACKET {
		return -1, errors.Join(errors.New("APK keeper requires sequenced packet transport"), err)
	}
	address, err := unix.Getsockname(fd)
	if err != nil {
		return -1, err
	}
	if _, ok := address.(*unix.SockaddrUnix); !ok {
		return -1, errors.New("APK keeper control socket is not local")
	}
	if credentials {
		enabled, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED)
		if err != nil || enabled != 1 {
			return -1, errors.Join(errors.New("APK keeper credential delivery is disabled"), err)
		}
	}
	return fd, nil
}

// Transfer only the original supervisor, native and helper pidfds. No native
// lock OFD is sent to the recovery observer. The socket must come from the
// launcher's retained socketpair; its peer must be this keeper's original parent.
func sendAPKRemovalKeeperHandoff(ctx context.Context, socket *os.File, plan apkRemovalBarrierPlan, helper apkNativeProcess, handles []*os.File) error {
	fd, err := attestAPKRemovalKeeperSocket(socket, false)
	if err != nil {
		return err
	}
	digest, err := apkRemovalBarrierPlanDigest(plan)
	if err != nil {
		return err
	}
	keeper, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return err
	}
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || int(peer.Pid) != keeper.ParentPID || int(peer.Uid) != os.Geteuid() || int(peer.Gid) != os.Getegid() {
		return errors.Join(errors.New("APK keeper control peer differs from its launcher"), err)
	}
	record := apkRemovalKeeperJournalRecord{Schema: apkRemovalKeeperJournalSchema, Plan: plan, Keeper: keeper, Helper: helper}
	if err = validateAPKRemovalKeeperJournalRecord(record); err != nil {
		return err
	}
	if len(handles) != 3 {
		return errors.New("APK keeper handoff requires three original descendant handles")
	}
	roles := []apkNativeProcess{plan.Supervisor, plan.Native, helper}
	fds := make([]int, 3)
	for i, f := range handles {
		if err = validateAPKRemovalProcessHandle(ctx, f, roles[i]); err != nil {
			return err
		}
		fds[i] = int(f.Fd())
	}
	raw, err := apkExecutionJSON(apkRemovalKeeperReady{"syswarden-apk-removal-keeper-ready/v1", digest, keeper, helper})
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	n, err := unix.SendmsgN(fd, raw, unix.UnixRights(fds...), nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
	if err != nil || n != len(raw) {
		return errors.Join(errors.New("APK keeper original handle transfer is incomplete"), err)
	}
	return nil
}

// Nonblocking receive after the caller's bounded readiness wait. SCM credentials
// authenticate the sending process, while the independently retained keeper
// handle, plan and original generations authenticate what it is allowed to send.
func receiveAPKRemovalKeeperHandoff(ctx context.Context, socket, keeperHandle *os.File, keeper apkNativeProcess, plan apkRemovalBarrierPlan) (handoff *apkRemovalKeeperHandoff, result error) {
	if ctx == nil || ctx.Err() != nil || keeper.ParentPID != os.Getpid() {
		return nil, errors.New("APK keeper handoff requires its original live launcher")
	}
	fd, err := attestAPKRemovalKeeperSocket(socket, true)
	if err != nil {
		return nil, err
	}
	if err = validateAPKRemovalProcessHandle(ctx, keeperHandle, keeper); err != nil {
		return nil, err
	}
	digest, err := apkRemovalBarrierPlanDigest(plan)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 8192)
	ancillary := make([]byte, unix.CmsgSpace(8*4)+unix.CmsgSpace(unix.SizeofUcred))
	n, count, flags, _, err := unix.Recvmsg(fd, raw, ancillary, unix.MSG_CMSG_CLOEXEC|unix.MSG_DONTWAIT)
	if err != nil {
		return nil, err
	}
	h := &apkRemovalKeeperHandoff{}
	defer func() {
		if result != nil {
			result = errors.Join(result, h.Close())
			handoff = nil
		}
	}()
	messages, err := unix.ParseSocketControlMessage(ancillary[:count])
	if err != nil {
		return nil, err
	}
	rights := 0
	// Collect every delivered descriptor before rejecting any ancillary field.
	for _, m := range messages {
		if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_RIGHTS {
			fds, e := unix.ParseUnixRights(&m)
			if e != nil {
				return nil, e
			}
			rights++
			for _, f := range fds {
				h.Handles = append(h.Handles, os.NewFile(uintptr(f), "apk-original-descendant"))
			}
		}
	}
	var credentials *unix.Ucred
	for _, m := range messages {
		if m.Header.Level != unix.SOL_SOCKET {
			return nil, errors.New("APK keeper ancillary level differs")
		}
		switch m.Header.Type {
		case unix.SCM_RIGHTS:
		case unix.SCM_CREDENTIALS:
			if credentials != nil {
				return nil, errors.New("APK keeper credentials are duplicated")
			}
			credentials, err = unix.ParseUnixCredentials(&m)
			if err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("APK keeper ancillary type differs")
		}
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n <= 0 || rights != 1 || len(h.Handles) != 3 || credentials == nil || int(credentials.Pid) != keeper.PID || int(credentials.Uid) != os.Geteuid() || int(credentials.Gid) != os.Getegid() {
		return nil, errors.New("APK keeper packet credentials or handle inventory differ")
	}
	var packet apkRemovalKeeperReady
	if err = decodeAPKTransitionJSON(raw[:n], &packet); err != nil {
		return nil, err
	}
	if packet.Schema != "syswarden-apk-removal-keeper-ready/v1" || packet.PlanSHA256 != digest || packet.Keeper != keeper {
		return nil, errors.New("APK keeper packet original binding differs")
	}
	if err = validateAPKRemovalKeeperJournalRecord(apkRemovalKeeperJournalRecord{Schema: apkRemovalKeeperJournalSchema, Plan: plan, Keeper: keeper, Helper: packet.Helper}); err != nil {
		return nil, err
	}
	for i, p := range []apkNativeProcess{plan.Supervisor, plan.Native, packet.Helper} {
		if err = validateAPKRemovalProcessHandle(ctx, h.Handles[i], p); err != nil {
			return nil, err
		}
	}
	if err = validateAPKRemovalProcessHandle(ctx, keeperHandle, keeper); err != nil {
		return nil, err
	}
	h.Helper = packet.Helper
	h.Credentials = *credentials
	h.PacketBytes = n
	h.preparation = &apkRemovalKeeperPreparationClaim{planSHA256: digest, keeper: keeper, helper: packet.Helper}
	copy(h.preparation.handles[:], h.Handles)
	return h, nil
}
