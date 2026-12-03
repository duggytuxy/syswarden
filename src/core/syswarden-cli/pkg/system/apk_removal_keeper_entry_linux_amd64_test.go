//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalKeeperEntryControlCannotGrantMutation(t *testing.T) {
	outside := apkNativeProcess{PID: 111, Start: 222}
	keeper := apkNativeProcess{PID: 333, ParentPID: 111, Start: 444}
	p := apkRemovalKeeperEntryControl{Schema: apkRemovalKeeperEntryControlSchema, Challenge: strings.Repeat("a", 64), Outside: outside, Keeper: keeper}
	for _, operation := range []string{"ready", "start", "abort", "finish"} {
		p.Operation = operation
		if err := validateAPKRemovalKeeperEntryControl(p, outside, keeper, p.Challenge); err != nil {
			t.Fatal("fixed parser control refused", operation, err)
		}
	}
	for _, operation := range []string{"resume", "confirm", "ack", "commit", "recover", "closed", "held"} {
		p.Operation = operation
		if err := validateAPKRemovalKeeperEntryControl(p, outside, keeper, p.Challenge); err == nil {
			t.Fatal("mutation or incomplete closure/custody inventory admitted", operation)
		}
	}
	p.Operation, p.Status = "closed", "aborted"
	if err := validateAPKRemovalKeeperEntryControl(p, outside, keeper, p.Challenge); err != nil {
		t.Fatal("data-only original closure notification refused", err)
	}
	p.Keeper.Start++
	if err := validateAPKRemovalKeeperEntryControl(p, outside, keeper, p.Challenge); err == nil {
		t.Fatal("another keeper generation admitted")
	}
}

func TestAPKRemovalKeeperOutsideWatcherProcessHelper(t *testing.T) {
	if os.Getenv("SYSWARDEN_TEST_KEEPER_WATCH_EXIT") == "1" {
		os.Exit(0)
	}
}

func TestAPKRemovalKeeperOutsideWatcherUsesOriginalExitedPidfd(t *testing.T) {
	ctx, finish := context.WithTimeout(t.Context(), 5*time.Second)
	defer finish()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, self, "-test.run=^TestAPKRemovalKeeperOutsideWatcherProcessHelper$") // #nosec G204 -- Exact inert test-binary role exits without native package execution.
	command.Env = append(os.Environ(), "SYSWARDEN_TEST_KEEPER_WATCH_EXIT=1")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	// Retain the actual child before Wait can make numeric PID reuse possible.
	fd, err := unix.PidfdOpen(command.Process.Pid, 0)
	if err != nil {
		_ = command.Process.Kill()
		_ = command.Wait()
		t.Fatal(err)
	}
	operation, cancel := context.WithCancel(ctx)
	defer cancel()
	watch := watchAPKRemovalOriginalOutside(operation, fd, cancel)
	defer func() { cancel(); <-watch; _ = unix.Close(fd) }()
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-watch:
		if err == nil || operation.Err() != context.Canceled {
			t.Fatal("original outside exit did not cancel keeper operation", err)
		}
	case <-ctx.Done():
		t.Fatal("original outside pidfd loss was not observed")
	}
}

func TestAPKRemovalKeeperSendOutcomeDistinguishesUndeliveredTimeout(t *testing.T) {
	ctx, peer, handle := apkRemovalDispatchTestPeer(t)
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()
	expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	if delivered, err := sendAPKRemovalDispatchPacketOutcome(expired, left, []byte("abort"), nil); delivered || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("pre-send deadline reported delivery", delivered, err)
	}
	if delivered, err := sendAPKRemovalDispatchPacketOutcome(ctx, left, []byte("abort"), nil); !delivered || err != nil {
		t.Fatal("actual original send did not report delivery", delivered, err)
	}
	p, err := receiveAPKRemovalDispatchPacket(ctx, right, peer, handle, 0)
	if err != nil || string(p.raw) != "abort" {
		t.Fatal("actual original packet differs", err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	ready := []unix.PollFd{apkFixturePollFile(t, right)}
	if n, err := unix.Poll(ready, 0); err != nil || n != 0 {
		t.Fatal("undelivered timeout left a replayed packet", n, err)
	}
}

func TestAPKRemovalOutsideCopyCannotCloseOriginalKeeper(t *testing.T) {
	original := &apkRemovalOutsideKeeperLaunch{}
	original.state = &apkRemovalOutsideKeeperState{owner: original}
	copy := &apkRemovalOutsideKeeperLaunch{state: original.state}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := copy.AbortAndClose(ctx); err == nil || original.state.releaseReady || original.state.closed {
		t.Fatal("copied outside owner changed original keeper custody")
	}
	if owner, err := startAPKRemovalOutsideKeeper(ctx, nil); err == nil || owner != nil {
		t.Fatal("missing original source started a keeper")
	}
}
