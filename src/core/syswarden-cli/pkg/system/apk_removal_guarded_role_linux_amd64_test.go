//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalGuardedControlOnlyAuthenticatesFixedOperations(t *testing.T) {
	ctx, peer, handle := apkRemovalDispatchTestPeer(t)
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()
	challenge := strings.Repeat("a", 64)
	for _, operation := range []string{"ready", "start", "abort"} {
		if err := sendAPKRemovalGuardedControl(ctx, left, operation, challenge, peer); err != nil {
			t.Fatal(err)
		}
		actual, err := receiveAPKRemovalGuardedControl(ctx, right, handle, peer, peer, challenge)
		if err != nil || actual != operation {
			t.Fatal("original control operation changed", actual, err)
		}
	}
	for _, operation := range []string{"confirm", "resume", "ack", "commit", "recover"} {
		if err := sendAPKRemovalGuardedControl(ctx, left, operation, challenge, peer); err == nil {
			t.Fatal("unsupported mutation control was sent", operation)
		}
		raw, err := apkExecutionJSON(apkRemovalGuardedControl{apkRemovalGuardedControlSchema, operation, challenge, peer})
		if err != nil {
			t.Fatal(err)
		}
		if err := sendAPKRemovalDispatchPacket(ctx, left, raw, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := receiveAPKRemovalGuardedControl(ctx, right, handle, peer, peer, challenge); err == nil {
			t.Fatal("unsupported mutation control was received", operation)
		}
	}
}

func TestAPKRemovalGuardedLaunchCannotUseMissingOrCopiedSource(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if launch, kept, err := startAPKRemovalKeeperStoppedNative(ctx, nil); err == nil || launch != nil || kept != nil {
		t.Fatal("missing source constructed an original process family")
	}
	original := &apkRemovalLaunchSource{}
	original.state = &apkRemovalLaunchSourceState{owner: original}
	copied := &apkRemovalLaunchSource{state: original.state}
	if launch, kept, err := startAPKRemovalKeeperStoppedNative(ctx, copied); err == nil || launch != nil || kept != nil {
		t.Fatal("copied source constructed an original process family")
	}
	if original.state.claimed || original.state.failed || original.state.closed {
		t.Fatal("copied source changed original source custody")
	}
	if err := copied.CloseAfterReaping(ctx); err == nil || original.state.closed {
		t.Fatal("copied source closed original custody")
	}
}

func TestAPKRemovalNativeBootstrapPreservesOriginalV1Bytes(t *testing.T) {
	old := struct {
		Schema    string                      `json:"schema"`
		Parent    apkNativeProcess            `json:"parent"`
		Source    nativeActivationRuntimeFile `json:"source"`
		Native    nativeActivationRuntimeFile `json:"native"`
		Selected  string                      `json:"selected"`
		Challenge string                      `json:"challenge"`
	}{Schema: apkRemovalNativeBootstrapSchema, Selected: "syswarden-base", Challenge: strings.Repeat("a", 64)}
	before, err := apkExecutionJSON(old)
	if err != nil {
		t.Fatal(err)
	}
	after, err := apkExecutionJSON(apkRemovalNativeBootstrapPacket{Schema: old.Schema, Parent: old.Parent, Source: old.Source, Native: old.Native, Selected: old.Selected, Challenge: old.Challenge})
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("prospective profile changed original v1 bootstrap bytes", err)
	}
}

// This inert closure fixture owns an ordinary pipe only. It cannot start a
// supervisor, construct signed-source admission or authorize a native phase.
func TestAPKRemovalGuardedClosureRetainsExpiredSourceDebt(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	source := &apkRemovalLaunchSource{source: read}
	source.state = &apkRemovalLaunchSourceState{owner: source}
	launch := &apkRemovalKeeperSupervisorLaunch{source: source}
	launch.state = &apkRemovalKeeperSupervisorLaunchState{owner: launch, childrenReaped: true, releaseReady: true, threadLocked: true}
	source.launch = launch
	runtime.LockOSThread()
	launch.state.ownerTID = unix.Gettid()
	defer func() {
		if launch.state.threadLocked {
			runtime.UnlockOSThread()
		}
	}()
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if err := launch.AbortAndClose(expired); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired final closure did not retain context debt", err)
	}
	if launch.state.closed || !launch.state.threadLocked || source.state.closed {
		t.Fatal("expired final closure concealed retained source custody")
	}
	if _, err := read.Stat(); err != nil {
		t.Fatal("expired final closure dropped the original descriptor", err)
	}
	fresh, done := context.WithTimeout(t.Context(), time.Second)
	defer done()
	if err := launch.AbortAndClose(fresh); err != nil {
		t.Fatal("fresh original closure retry failed", err)
	}
	if !launch.state.closed || launch.state.threadLocked || !source.state.closed {
		t.Fatal("fresh original closure did not complete exactly once")
	}
	if _, err := read.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatal("original descriptor remained open after genuine closure", err)
	}
	if err := launch.AbortAndClose(fresh); err != nil {
		t.Fatal("completed original closure was not idempotent", err)
	}
}
