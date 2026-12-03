//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"syswarden-cli/pkg/wireguardstate"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenRCPolicyGuardPinsManagerAcrossCompleteFileTransition(t *testing.T) {
	host, _, mutex, fence := openRCFenceObservationFixture(t)
	source, err := wireguardstate.InspectOwnedPolicy(host.root, host.uid, host.gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := mutex.Close(); err != nil {
		t.Fatal(err)
	}
	view, _, _, err := inspectOpenRCPolicyHost(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := acquireOpenRCPolicyGuard(t.Context(), host, view, source, fence.ApprovalSHA256)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	check := func() error { return guard.Revalidate(t.Context()) }
	if err := wireguardstate.BeginPolicyTransitionGuarded(host.root, source, host.uid, host.gid, check); err != nil {
		t.Fatal(err)
	}
	state, err := wireguardstate.InspectPolicyTransition(host.root, host.uid, host.gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := wireguardstate.ContinuePolicyTransitionGuarded(host.root, state, host.uid, host.gid, check); err != nil {
		t.Fatal(err)
	}
	state, err = wireguardstate.InspectPolicyTransition(host.root, host.uid, host.gid)
	if err != nil {
		t.Fatal(err)
	}
	if !state.FilesCommitted {
		t.Fatal("guarded file pair was not committed")
	}
	if err := wireguardstate.RetireOpenRCPolicyFenceGuarded(host.root, fence, state, host.uid, host.gid, check); err != nil {
		t.Fatal(err)
	}
	if err := wireguardstate.FinalizePolicyTransitionGuarded(host.root, state, host.uid, host.gid, check); err != nil {
		t.Fatal(err)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if err := wireguardstate.RefusePendingPolicyTransition(host.root); err != nil {
		t.Fatal(err)
	}
	if err := guard.Revalidate(t.Context()); err == nil {
		t.Fatal("closed guard retained authority")
	}
}

func TestOpenRCPolicyGuardRefusesDriftAndPreservesFence(t *testing.T) {
	for _, kind := range []string{"stale-preview", "wrong-approval", "replaced-fence", "manager-config", "cancelled", "preexisting-held", "preexisting-unlocked"} {
		t.Run(kind, func(t *testing.T) {
			host, files, mutex, fence := openRCFenceObservationFixture(t)
			source, err := wireguardstate.InspectOwnedPolicy(host.root, host.uid, host.gid)
			if err != nil {
				t.Fatal(err)
			}
			if err := mutex.Close(); err != nil {
				t.Fatal(err)
			}
			name := openRCWireGuardMutexDirectory + "/" + ownedOpenRCWireGuardService
			var previous *os.File
			if strings.HasPrefix(kind, "preexisting-") {
				previous, err = files.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
				if err != nil {
					t.Fatal(err)
				}
				defer previous.Close()
				if kind == "preexisting-held" {
					if err := unix.Flock(int(previous.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
						t.Fatal(err)
					}
				}
			}
			view, _, _, err := inspectOpenRCPolicyHost(t.Context(), host)
			if err != nil {
				t.Fatal(err)
			}
			approval := fence.ApprovalSHA256
			if kind == "stale-preview" {
				view.SHA256 = strings.Repeat("0", 64)
			}
			if kind == "wrong-approval" {
				approval = strings.Repeat("b", 64)
			}
			guard, err := acquireOpenRCPolicyGuard(t.Context(), host, view, source, approval)
			if kind == "stale-preview" || kind == "wrong-approval" || kind == "preexisting-held" {
				if err == nil {
					if cleanupErr := guard.Close(); cleanupErr != nil {
						t.Error("private fixture cleanup:", cleanupErr)
					}
					t.Fatal("unapproved or live custody accepted")
				}
				again, e := wireguardstate.InspectOpenRCPolicyFence(host.root, host.uid, host.gid)
				if e != nil || !reflect.DeepEqual(fence, again) {
					t.Fatal("refused custody modified fence", e)
				}
				if previous != nil {
					if _, err := files.Lstat(name); err != nil {
						t.Fatal("live native mutex was removed", err)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer guard.Close()
			switch kind {
			case "replaced-fence":
				name := strings.TrimPrefix(wireguardstate.OpenRCPolicyFencePath, "/")
				if err := files.Rename(name, name+".original"); err != nil {
					t.Fatal(err)
				}
				if err := files.WriteFile(name, []byte(wireguardstate.OpenRCPolicyFenceContent), 0600); err != nil {
					t.Fatal(err)
				}
			case "manager-config":
				if err := files.WriteFile("etc/rc.conf", []byte("rc_parallel=YES\n"), 0644); err != nil {
					t.Fatal(err)
				} // #nosec G306 -- exact protected native configuration fixture
			}
			ctx := t.Context()
			if kind == "cancelled" {
				var cancel func()
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err = guard.Revalidate(ctx)
			if (err == nil) != (kind == "preexisting-unlocked") {
				t.Fatal("wrong host custody result", kind, err)
			}
			if kind == "preexisting-unlocked" {
				if err := guard.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := files.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("exact released native mutex remains", err)
				}
			}
		})
	}
}
