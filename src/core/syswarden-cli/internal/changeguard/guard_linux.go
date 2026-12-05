// Package changeguard observes selected changes to already held local Linux files.
package changeguard

import (
	"errors"
	"fmt"
	"math"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// ErrChanged includes an unobservable or invalidated watch.
var ErrChanged = errors.New("native file change observation is no longer intact")

// Guard owns one nonblocking inotify queue. Any selected event, watch loss or
// overflow permanently invalidates it. It never reads or changes watched data.
type Guard struct {
	mu            sync.Mutex
	fd            int
	open          bool
	failed        bool
	registrations int
}

func New() (*Guard, error) {
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		return nil, err
	}
	if fd > math.MaxInt32 {
		return nil, errors.Join(ErrChanged, unix.Close(fd))
	}
	return &Guard{fd: fd, open: true}, nil
}

// MaximumRegistrations bounds the number of watches installed on one queue.
const MaximumRegistrations = 64

// Watch follows the kernel descriptor link only while the original is held.
// Repeated watches of the same inode add events to the existing mask.
// A guard permits at most 64 registrations before it must be replaced.
func (g *Guard) Watch(file *os.File, mask uint32) error {
	if g == nil {
		return ErrChanged
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.open || g.failed {
		return ErrChanged
	}
	g.failed = true
	const allowed = unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_MOVE_SELF | unix.IN_DELETE_SELF
	if file == nil || mask == 0 || mask & ^uint32(allowed) != 0 || g.registrations >= MaximumRegistrations {
		return ErrChanged
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	var attachErr error
	err = raw.Control(func(fd uintptr) {
		var held, named unix.Stat_t
		if fd > math.MaxInt32 {
			attachErr = ErrChanged
			return
		}
		path := fmt.Sprintf("/proc/self/fd/%d", fd)
		if attachErr = unix.Fstat(int(fd), &held); attachErr != nil {
			return
		}
		switch held.Mode & unix.S_IFMT {
		case unix.S_IFDIR, unix.S_IFREG:
		default:
			attachErr = ErrChanged
			return
		}
		check := func() error {
			if err := unix.Stat(path, &named); err != nil {
				return err
			}
			if held.Dev != named.Dev || held.Ino != named.Ino || held.Mode&unix.S_IFMT != named.Mode&unix.S_IFMT {
				return ErrChanged
			}
			return nil
		}
		if attachErr = check(); attachErr != nil {
			return
		}
		if _, attachErr = unix.InotifyAddWatch(g.fd, path, mask|unix.IN_MASK_ADD); attachErr != nil {
			return
		}
		attachErr = check()
	})
	if err != nil || attachErr != nil {
		return errors.Join(ErrChanged, err, attachErr)
	}
	g.registrations++
	g.failed = false
	return nil
}

const maximumPollAttempts = 8

// Check leaves every event queued. Zero-time polls detect pending events,
// overflow, lost watches and descriptor errors without draining an unbounded
// queue or relying on a userspace reader having already run.
func (g *Guard) Check() error {
	return g.checkWithPoll(unix.Poll)
}

func (g *Guard) checkWithPoll(poll func([]unix.PollFd, int) (int, error)) error {
	if g == nil {
		return ErrChanged
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.open || g.failed || g.registrations == 0 {
		return ErrChanged
	}
	fds := []unix.PollFd{{Fd: int32(g.fd), Events: unix.POLLIN}} // #nosec G115 -- New verifies the native descriptor fits poll's signed width.
	for attempt := 1; ; attempt++ {
		ready, err := poll(fds, 0)
		// A signal can interrupt ppoll before it reports readiness. The kernel
		// queue remains intact. Bound retries so a signal storm refuses the check.
		if err == unix.EINTR && ready == -1 && fds[0].Revents == 0 && attempt < maximumPollAttempts {
			continue
		}
		if err != nil || ready != 0 || fds[0].Revents != 0 {
			g.failed = true
			return errors.Join(ErrChanged, err)
		}
		return nil
	}
}

func (g *Guard) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.open {
		return nil
	}
	g.open = false
	return unix.Close(g.fd)
}
