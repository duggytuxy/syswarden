package changeguard

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOriginalWatchSurvivesSecondMask(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	first, err := root.OpenFile("original", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := root.Open("original")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	guard, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := guard.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := guard.Watch(first, unix.IN_MODIFY); err != nil {
		t.Fatal(err)
	}
	if err := guard.Watch(second, unix.IN_ATTRIB); err != nil {
		t.Fatal(err)
	}
	if err := guard.Check(); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Write([]byte("observed")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := guard.Check(); !errors.Is(err, ErrChanged) {
			t.Fatal("the initial modification watch was lost", err)
		}
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if err := guard.Check(); !errors.Is(err, ErrChanged) {
		t.Fatal("closed watch accepted", err)
	}
	if _, err := second.Stat(); err != nil {
		t.Fatal("owned watch closed the caller's descriptor", err)
	}
}

func TestFailedWatchCannotAuthorizeAnotherRead(t *testing.T) {
	f, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dir, err := f.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	g, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if err := g.Watch(dir, unix.IN_CREATE); err != nil {
		t.Fatal(err)
	}
	if err := g.Watch(dir, unix.IN_ONESHOT); !errors.Is(err, ErrChanged) {
		t.Fatal("unsupported flags accepted", err)
	}
	if err := g.Check(); !errors.Is(err, ErrChanged) {
		t.Fatal("uncertain handle accepted", err)
	}
}

func TestCheckRetriesOnlyInterruptedPolling(t *testing.T) {
	for _, tc := range []struct {
		name    string
		calls   int
		failure error
	}{
		{"interrupted-then-quiet", 2, nil},
		{"event-during-interruption", 2, ErrChanged},
		{"continued-interruptions", maximumPollAttempts, unix.EINTR},
		{"descriptor-error", 1, unix.EBADF},
		{"readiness-with-interruption", 1, unix.EINTR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			dir, err := root.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			g, err := New()
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			if err := g.Watch(dir, unix.IN_CREATE); err != nil {
				t.Fatal(err)
			}
			calls := 0
			poll := func(fds []unix.PollFd, timeout int) (int, error) {
				calls++
				if len(fds) != 1 || fds[0].Events != unix.POLLIN || timeout != 0 {
					t.Fatal("unexpected poll request")
				}
				switch tc.name {
				case "continued-interruptions":
					return -1, unix.EINTR
				case "descriptor-error":
					return -1, unix.EBADF
				case "readiness-with-interruption":
					fds[0].Revents = unix.POLLERR
					return -1, unix.EINTR
				}
				if calls == 1 {
					if tc.name == "event-during-interruption" {
						if err := root.WriteFile("changed", nil, 0600); err != nil {
							t.Fatal(err)
						}
					}
					return -1, unix.EINTR
				}
				return unix.Poll(fds, timeout)
			}
			err = g.checkWithPoll(poll)
			if calls != tc.calls || !errors.Is(err, tc.failure) {
				t.Fatalf("calls %d, error %v", calls, err)
			}
			if tc.failure == nil {
				if err := g.Check(); err != nil {
					t.Fatal("quiet guard failed", err)
				}
			} else if !errors.Is(err, ErrChanged) || !errors.Is(g.Check(), ErrChanged) {
				t.Fatal("failed guard was not permanently invalidated", err)
			}
		})
	}
}
