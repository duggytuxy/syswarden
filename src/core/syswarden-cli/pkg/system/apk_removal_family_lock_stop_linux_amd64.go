//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"reflect"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

type apkRemovalFamilyLockStopRequest struct {
	Original *apkRemovalFamilyLockStop
	Reply    chan apkRemovalFamilyLockStopReply
}

type apkRemovalFamilyLockStopReply struct {
	Stop *apkRemovalFamilyLockStop
	Err  error
}

// Only the original tracer can issue this retained stop. It owns a duplicate
// process handle, never the native lock OFD. There is deliberately no resume
// method: under-lock origin and consumer admission are still required.
type apkRemovalFamilyLockStop struct {
	family       *apkRemovalFamilyController
	boundary     *apkRemovalFamilyLockBoundary
	native       apkNativeProcess
	supervisor   apkNativeProcess
	handle       *os.File
	lock         apkDatabaseLockProposal
	repositories apkRemovalRepositoryBinding
	descriptor   int
	mountID      uint64
	boot         string
	tracer       int
	sequence     uint64
	state        *apkRemovalFamilyLockStopState
}

type apkRemovalFamilyLockStopState struct {
	mu               sync.Mutex
	owner            *apkRemovalFamilyLockStop
	handoffAttempted bool
	advanced         atomic.Bool
	challenge        string
	closed, failed   bool
}

func (c *apkRemovalFamilyController) AwaitNativeLockStop(ctx context.Context) (*apkRemovalFamilyLockStop, error) {
	return c.originalNativeLockStop(ctx, nil)
}

func (c *apkRemovalFamilyController) originalNativeLockStop(ctx context.Context, original *apkRemovalFamilyLockStop) (*apkRemovalFamilyLockStop, error) {
	if original != nil && original.state != nil && original.state.advanced.Load() {
		return nil, errors.New("APK original flock-stop authority has already been consumed")
	}
	if c == nil || ctx == nil || c.lockBoundary == nil || c.lockRequests == nil {
		return nil, errors.New("APK native lock stop requires its original family boundary")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK native lock stop requires a finite wait deadline")
	}
	request := apkRemovalFamilyLockStopRequest{Original: original, Reply: make(chan apkRemovalFamilyLockStopReply)}
	select {
	case c.lockRequests <- request:
	case <-c.done:
		return nil, errors.Join(errors.New("APK native family ended before its original lock stop"), c.final.Err)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case reply := <-request.Reply:
		if err := ctx.Err(); err != nil {
			// The original stop remains held until the controller is aborted.
			return reply.Stop, errors.Join(err, reply.Err)
		}
		return reply.Stop, reply.Err
	case <-c.done:
		return nil, errors.Join(errors.New("APK native family ended while retaining its original lock stop"), c.final.Err)
	}
}

func (b *apkRemovalFamilyLockBoundary) serveStop(ctx context.Context, record apkRemovalFamilyRecord, tasks map[int]*apkRemovalFamilyTask, handles map[int]int, request apkRemovalFamilyLockStopRequest) (stop *apkRemovalFamilyLockStop, result error) {
	if !b.held || b.entry != nil || b.lockFD < 0 {
		return nil, errors.New("APK original successful-flock stop is not held")
	}
	if err := b.checkStopped(ctx, record, tasks, handles); err != nil {
		return nil, err
	}
	if err := b.checkNativeRepositories(ctx, handles[record.Root]); err != nil {
		return nil, err
	}
	if b.lockFD == b.repositories.binding.Descriptor {
		return nil, errors.New("APK original stopped lock aliases its repositories descriptor")
	}
	identity, mount, raw, err := b.nativeDescriptor(b.lockFD)
	if err != nil || identity != b.named.proposal.Lock || mount != b.lockMount {
		return nil, errors.Join(errors.New("APK original stopped lock descriptor changed"), err)
	}
	if _, err := parseAPKRemovalDescriptorFlock([]byte(raw), b.native.PID, identity.Inode, mount); err != nil {
		return nil, err
	}
	if request.Original != nil {
		if b.stop != request.Original || b.stop.state == nil || b.stop.state.owner != b.stop || b.stop.boundary != b || b.stop.family != b.family || b.stop.sequence != b.sequence || b.stop.native != b.native || b.stop.supervisor != b.supervisor || b.stop.descriptor != b.lockFD || b.stop.mountID != b.lockMount || b.stop.boot != b.boot || b.stop.repositories != b.repositories.binding || b.stop.tracer != b.tracer || !reflect.DeepEqual(b.stop.lock, b.named.proposal) {
			return nil, errors.New("APK native held-stop copy cannot revalidate original custody")
		}
		return b.stop, nil
	}
	if b.claimed || b.stop != nil {
		return nil, errors.New("APK original successful-flock stop claim is one-shot")
	}
	b.claimed = true
	fd, err := unix.FcntlInt(uintptr(handles[b.native.PID]), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	s := &apkRemovalFamilyLockStop{family: b.family, boundary: b, native: b.native, supervisor: b.supervisor, repositories: b.repositories.binding, handle: os.NewFile(uintptr(fd), "apk-original-native-lock-stop"), descriptor: b.lockFD, mountID: b.lockMount, boot: b.boot, tracer: b.tracer, sequence: b.sequence}
	s.state = &apkRemovalFamilyLockStopState{owner: s}
	rawLock, err := apkExecutionJSON(b.named.proposal)
	if err == nil {
		err = decodeAPKTransitionJSON(rawLock, &s.lock)
	}
	if err != nil {
		return nil, errors.Join(err, s.handle.Close())
	}
	b.stop = s
	return s, nil
}

func (s *apkRemovalFamilyLockStop) SendToKeeper(ctx context.Context, socket *os.File, keeper apkNativeProcess, keeperHandle *os.File) (result error) {
	if s == nil || s.state == nil {
		return errors.New("APK native lock handoff lacks its original stop owner")
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.owner != s || s.state.closed || s.state.failed || s.state.handoffAttempted {
		return errors.New("APK native stopped-lock handoff is one-shot")
	}
	s.state.handoffAttempted = true
	defer func() {
		if result != nil {
			s.state.failed = true
		}
	}()
	if ctx == nil || s.supervisor.PID != os.Getpid() || s.supervisor.ParentPID != keeper.PID || keeper.Executable != s.supervisor.Executable || s.family == nil {
		return errors.New("APK native stopped-lock handoff lacks its actual original keeper parent")
	}
	if err := validateAPKRemovalProcessHandle(ctx, keeperHandle, keeper); err != nil {
		return err
	}
	if _, err := s.family.originalNativeLockStop(ctx, s); err != nil {
		return err
	}
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return err
	}
	s.state.challenge = challenge
	offer := apkRemovalNativeLockStopOffer{
		Schema: apkRemovalNativeLockStopOfferSchema, Profile: apkRemovalNativeLockStopProfile,
		Challenge: challenge, BootID: s.boot, Supervisor: s.supervisor, Native: s.native,
		Lock: s.lock, Descriptor: s.descriptor, MountID: s.mountID, Tracer: s.tracer,
		StopSequence: s.sequence, Repositories: s.repositories,
	}
	raw, err := apkExecutionJSON(offer)
	if err != nil {
		return err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, socket, raw, []*os.File{s.handle}); err != nil {
		return err
	}
	if _, err := s.family.originalNativeLockStop(ctx, s); err != nil {
		return err
	}
	return validateAPKRemovalProcessHandle(ctx, keeperHandle, keeper)
}

func (s *apkRemovalFamilyLockStop) CloseAfterReaping(ctx context.Context) error {
	if s == nil || s.state == nil || ctx == nil {
		return errors.New("APK native lock stop closure lacks its original owner")
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.owner != s || s.family == nil || s.handle == nil {
		return errors.New("APK native lock stop copy cannot close original custody")
	}
	if s.state.closed {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-s.family.done:
	default:
		return errors.New("APK native lock stop retains an unreaped original family")
	}
	if !s.family.final.Record.CleanupComplete {
		return errors.New("APK native lock stop retains incomplete family cleanup")
	}
	reaped, err := apkRemovalOriginalProcessReaped(ctx, s.handle)
	if err != nil || !reaped {
		return errors.Join(errors.New("APK native lock stop original process remains unreaped"), err)
	}
	s.state.closed = true
	return s.handle.Close()
}
