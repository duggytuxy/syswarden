//go:build linux

package config

import (
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A signal can interrupt the wait while the real child is starting. Retry
// only the readiness check, never the descriptor transfer or a lock check.
func waitReferenceTestPacket(fd int, now func() time.Time, poll func([]unix.PollFd, int) (int, error)) error {
	if fd < 0 || fd > math.MaxInt32 {
		return unix.EBADF
	}
	deadline := now().Add(3 * time.Second)
	for range 8 {
		left := deadline.Sub(now())
		if left <= 0 {
			return os.ErrDeadlineExceeded
		}
		target := unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
		set := []unix.PollFd{target}
		n, err := poll(set, int((left+time.Millisecond-1)/time.Millisecond))
		if !now().Before(deadline) {
			return os.ErrDeadlineExceeded
		}
		if n == -1 && err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return os.ErrDeadlineExceeded
		}
		// The child can exit immediately after sending its final receipt.
		// A hangup alone cannot stand in for the actual queued packet.
		events := set[0].Revents
		if n != 1 || set[0].Fd != target.Fd || set[0].Events != target.Events ||
			(events != unix.POLLIN && events != unix.POLLIN|unix.POLLHUP) {
			return unix.EIO
		}
		return nil
	}
	return unix.EINTR
}

func TestRemovalPublicationReferenceInterruptedWait(t *testing.T) {
	for _, tc := range []struct {
		name      string
		count     int
		events    int16
		result    int
		err, want error
	}{
		{"readable", 2, unix.POLLIN, 1, nil, nil},
		{"queued at exit", 2, unix.POLLIN | unix.POLLHUP, 1, nil, nil},
		{"hangup alone", 2, unix.POLLHUP, 1, nil, unix.EIO},
		{"invalid", 2, unix.POLLIN | unix.POLLNVAL, 1, nil, unix.EIO},
		{"timeout", 2, 0, 0, nil, os.ErrDeadlineExceeded},
		{"late", 2, unix.POLLIN, 1, nil, os.ErrDeadlineExceeded},
		{"failed", 2, 0, -1, unix.EBADF, unix.EBADF},
		{"ambiguous", 2, 0, 1, unix.EINTR, unix.EINTR},
		{"persistent", 8, 0, -1, unix.EINTR, unix.EINTR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := time.Now()
			calls := 0
			err := waitReferenceTestPacket(42, func() time.Time { return at }, func(set []unix.PollFd, ms int) (int, error) {
				if len(set) != 1 || set[0] != (unix.PollFd{Fd: 42, Events: unix.POLLIN}) || ms != 3000-calls*250 {
					t.Fatal("original descriptor, fresh events or remaining wait budget lost")
				}
				calls++
				if calls == 1 {
					set[0].Revents = unix.POLLIN
					at = at.Add(250 * time.Millisecond)
					return -1, unix.EINTR
				}
				if tc.name == "late" {
					at = at.Add(2750 * time.Millisecond)
				} else {
					at = at.Add(250 * time.Millisecond)
				}
				set[0].Revents = tc.events
				return tc.result, tc.err
			})
			if calls != tc.count || !errors.Is(err, tc.want) {
				t.Fatal("unexpected readiness result", calls, err)
			}
		})
	}
}

func referenceTestReceive(fd int) (string, []int, *unix.Ucred, error) {
	if err := waitReferenceTestPacket(fd, time.Now, unix.Poll); err != nil {
		return "", nil, nil, err
	}
	data, control := make([]byte, 64), make([]byte, unix.CmsgSpace(4)+unix.CmsgSpace(unix.SizeofUcred))
	n, c, flags, _, err := unix.Recvmsg(fd, data, control, unix.MSG_CMSG_CLOEXEC|unix.MSG_DONTWAIT)
	if err != nil {
		return "", nil, nil, err
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return "", nil, nil, errors.New("truncated reference fixture packet")
	}
	messages, err := unix.ParseSocketControlMessage(control[:c])
	if err != nil {
		return "", nil, nil, err
	}
	var rights []int
	var credentials *unix.Ucred
	for _, message := range messages {
		if message.Header.Level != unix.SOL_SOCKET {
			return "", rights, nil, errors.New("unexpected reference fixture ancillary level")
		}
		switch message.Header.Type {
		case unix.SCM_RIGHTS:
			fds, e := unix.ParseUnixRights(&message)
			rights = append(rights, fds...)
			if e != nil {
				return "", rights, nil, e
			}
		case unix.SCM_CREDENTIALS:
			credentials, err = unix.ParseUnixCredentials(&message)
			if err != nil {
				return "", rights, nil, err
			}
		default:
			return "", rights, nil, errors.New("unexpected reference fixture ancillary type")
		}
	}
	return string(data[:n]), rights, credentials, nil
}

func TestRemovalPublicationReferenceChild(t *testing.T) {
	if os.Getenv("SYSWARDEN_REMOVAL_REFERENCE_TEST_CHILD") != "1" {
		return
	}
	socket := os.NewFile(3, "private-reference-fixture-socket")
	defer socket.Close()
	text, rights, peer, err := referenceTestReceive(3)
	if err != nil || text != "reference" || len(rights) != 1 || peer == nil || int(peer.Pid) != os.Getppid() {
		t.Fatal("original parent reference differs", err)
	}
	file := os.NewFile(uintptr(rights[0]), "private-received-publication-reference")
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.IsDir() {
		t.Fatal("received reference is not original directory", err)
	}
	if err := unix.Sendmsg(3, []byte("held"), nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	text, rights, peer, err = referenceTestReceive(3)
	if err != nil || text != "close" || len(rights) != 0 || peer == nil || int(peer.Pid) != os.Getppid() {
		t.Fatal("original parent close instruction differs", err)
	}
	// Close only. LOCK_UN here would release the parent's shared description.
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Sendmsg(3, []byte("closed"), nil, nil, 0); err != nil {
		t.Fatal(err)
	}
}

func TestRemovalPublicationReferenceActualChildSharesOriginalFlockLifetime(t *testing.T) {
	for _, parentFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("parent-first-%t", parentFirst), func(t *testing.T) {
			policy, store, _ := activationApprovalFixture(t)
			publication, err := holdRemovalPublicationAt(t.Context(), policy.root, store.uid)
			if err != nil {
				t.Fatal(err)
			}
			defer publication.Close()
			if _, err := publication.borrowActivationAbsentAt(t.Context(), store); err != nil {
				t.Fatal(err)
			}
			reference, err := publication.DuplicateRemovalReference(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer reference.Close()
			if other, err := publication.DuplicateRemovalReference(t.Context()); err == nil || other != nil {
				t.Fatal("original publication issued a second transfer", err)
			}
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			left, right := os.NewFile(uintptr(fds[0]), "reference-parent"), os.NewFile(uintptr(fds[1]), "reference-child")
			defer left.Close()
			defer right.Close()
			for _, fd := range fds {
				if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
					t.Fatal(err)
				}
				timeout := unix.Timeval{Sec: 3}
				if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
					t.Fatal(err)
				}
				if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &timeout); err != nil {
					t.Fatal(err)
				}
			}
			child := exec.Command("/proc/self/exe", "-test.run=^TestRemovalPublicationReferenceChild$", "-test.timeout=10s")
			child.Env = append(os.Environ(), "SYSWARDEN_REMOVAL_REFERENCE_TEST_CHILD=1")
			child.ExtraFiles = []*os.File{right}
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			waited := false
			defer func() {
				if !waited {
					_ = child.Process.Kill()
					_ = child.Wait()
				}
			}()
			if err := right.Close(); err != nil {
				t.Fatal(err)
			}
			if err := unix.Sendmsg(int(left.Fd()), []byte("reference"), unix.UnixRights(int(reference.Fd())), nil, 0); err != nil {
				t.Fatal(err)
			}
			text, rights, peer, err := referenceTestReceive(int(left.Fd()))
			if err != nil || text != "held" || len(rights) != 0 || peer == nil || int(peer.Pid) != child.Process.Pid {
				t.Fatal("actual child did not retain original reference", err)
			}
			contender, err := os.Open(policy.root)
			if err != nil {
				t.Fatal(err)
			}
			defer contender.Close()
			blocked := func() {
				t.Helper()
				if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
					t.Fatal("original shared flock was released", err)
				}
			}
			blocked()
			if parentFirst {
				if err := errors.Join(reference.Close(), publication.Close()); err != nil {
					t.Fatal(err)
				}
				blocked()
			}
			if err := unix.Sendmsg(int(left.Fd()), []byte("close"), nil, nil, 0); err != nil {
				t.Fatal(err)
			}
			text, rights, peer, err = referenceTestReceive(int(left.Fd()))
			if err != nil || text != "closed" || len(rights) != 0 || peer == nil || int(peer.Pid) != child.Process.Pid {
				t.Fatal("actual child close receipt differs", err)
			}
			if err := child.Wait(); err != nil {
				t.Fatal(err)
			}
			waited = true
			if !parentFirst {
				blocked()
				if err := errors.Join(reference.Close(), publication.Close()); err != nil {
					t.Fatal(err)
				}
			}
			if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal("final reference closure did not release flock", err)
			}
		})
	}
}
