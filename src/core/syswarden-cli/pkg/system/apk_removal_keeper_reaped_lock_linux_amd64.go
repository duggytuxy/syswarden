//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// ObserveAfterReaping observes the original keeper's retained description only
// after its actual launch owner has reaped the supervisor and adopted family.
// The observation carries no resume, mutation, recovery or closure authority.
func (c *apkRemovalKeeperStoppedLock) ObserveAfterReaping(ctx context.Context) (_ apkRemovalHeldLockObservation, result error) {
	var empty apkRemovalHeldLockObservation
	if c == nil {
		return empty, errors.New("APK reaped-lock observation lacks original keeper custody")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owner != c || c.failed || c.closed || !c.sent || !c.nativeBound || c.lock == nil || !c.hasOriginalClaim() || ctx == nil {
		return empty, errors.New("APK reaped-lock observation requires the original successful keeper receipt")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return empty, errors.New("APK reaped-lock observation requires a finite deadline")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	l := c.launch
	l.state.mu.Lock()
	valid := l.state.owner == l && l.state.nativeLockOwner == c && l.state.nativeLockAttempted &&
		l.state.abortAttempted && l.state.childrenReaped && l.state.reapErr == nil &&
		!l.state.releaseReady && !l.state.closed && l.state.threadLocked && l.state.ownerTID == unix.Gettid() &&
		l.command != nil && l.command.Process != nil && l.state.command == l.command && l.state.process == l.command.Process &&
		l.command.Process.Pid == l.supervisor.PID && l.done != nil &&
		l.source != nil && l.source.launch == l && l.source.creator == l.keeper
	l.state.mu.Unlock()
	if !valid || l.keeper.PID != os.Getpid() || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return empty, errors.New("APK reaped-lock observation precedes original family reaping or changed keeper ownership")
	}
	select {
	case <-l.done:
	default:
		return empty, errors.New("APK reaped-lock observation lacks the original supervisor wait")
	}
	// Abort deliberately marks the live launch failed. Its retained signed source
	// and original creator remain checkable until the separate closure phase.
	if err := l.source.check(ctx); err != nil {
		return empty, err
	}
	for _, handle := range []*os.File{l.supervisorHandle, c.supervisorHandle, c.nativeHandle} {
		reaped, err := apkRemovalOriginalProcessReaped(ctx, handle)
		if err != nil || !reaped {
			return empty, errors.Join(errors.New("APK reaped-lock observation lacks original process reaping"), err)
		}
	}
	observed, err := c.lock.Observe(ctx, true)
	if err != nil {
		c.failed = true
		return empty, err
	}
	if !observed.Exited || observed.Original != c.lock.proof || observed.Original.Native != c.offer.Native || observed.Original.Lock != c.offer.Lock.Lock || observed.Original.MountID != c.offer.MountID {
		c.failed = true
		return empty, errors.New("APK reaped-lock observation lost the original stopped native description")
	}
	return observed, ctx.Err()
}
