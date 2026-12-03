//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The existing wrong-command trace fixture has a real keeper subreaper,
// a supervisor and a rejected helper. The keeper withholds adopted-child
// reaping until it receives the original refusal on its control socket.
func apkFirstHookTestControlForSupervisor(t *testing.T, command *exec.Cmd) (*os.File, *os.File) {
	t.Helper()
	keeper, supervisor, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = keeper.Close(); _ = supervisor.Close() })
	fd := len(command.ExtraFiles) + 3
	command.ExtraFiles = append(command.ExtraFiles, supervisor)
	command.Env = append(command.Env, "SYSWARDEN_TEST_FIRST_HOOK_TRACE_CONTROL="+strconv.Itoa(fd))
	return keeper, supervisor
}

func apkFirstHookTestInheritedControl(t *testing.T) *os.File {
	t.Helper()
	fd, err := strconv.Atoi(os.Getenv("SYSWARDEN_TEST_FIRST_HOOK_TRACE_CONTROL"))
	if err != nil || fd < 3 {
		t.Fatal("inert supervisor lacks its original keeper control descriptor", err)
	}
	unix.CloseOnExec(fd)
	socket := os.NewFile(uintptr(fd), "inert-supervisor-refusal-control")
	t.Cleanup(func() { _ = socket.Close() })
	return socket
}

func apkFirstHookTestAwaitEarlyRefusal(t *testing.T, ctx context.Context, launch *apkRemovalKeeperSupervisorLaunch, socket *os.File) error {
	t.Helper()
	supervisor, err := observeAPKNativeProcess(ctx, launch.command.Process.Pid)
	if err != nil {
		return err
	}
	launch.socket, launch.supervisor, launch.challenge = socket, supervisor, strings.Repeat("b", 64)
	launch.state.abortAttempted = false
	// Allow the supervisor to finish its inert launch before timing the
	// listener exchange. Both records use the genuine peer credentials/pidfd.
	ready, err := receiveAPKRemovalDispatchPacket(ctx, socket, supervisor, launch.supervisorHandle, 0)
	if err != nil {
		return err
	}
	if !bytes.Equal(ready.raw, []byte("inert-tracer-ready")) {
		return errors.Join(errors.New("inert tracer readiness differs"), ready.Close())
	}
	if err := ready.Close(); err != nil {
		return err
	}
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "hook.sock"), Net: "unixpacket"})
	if err != nil {
		return err
	}
	defer listener.Close()
	file, err := listener.File()
	if err != nil {
		return err
	}
	defer file.Close()
	request := apkRemovalFirstHookExchange{Schema: apkRemovalFirstHookExchangeSchema, Operation: "advance", Binding: apkRemovalFirstHookBinding{Schema: apkRemovalFirstHookBindingSchema, Intent: apkRemovalFirstHookIntent{Challenge: launch.challenge, Supervisor: supervisor}}}
	raw, err := apkExecutionJSON(request)
	if err != nil {
		return err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, socket, raw, []*os.File{file}); err != nil {
		return err
	}
	// The tracer's four-second reaping budget cannot unblock this wait.
	wait, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	response, err := receiveAPKRemovalDispatchPacketInventory(wait, socket, supervisor, launch.supervisorHandle, []int{0, 1})
	if err != nil {
		return err
	}
	defer response.Close()
	var packet apkRemovalFirstHookExchange
	if err := decodeAPKTransitionJSON(response.raw, &packet); err != nil {
		return err
	}
	if err := validateAPKRemovalFirstHookRefusal(packet, request, response.raw, len(response.files)); err != nil {
		return err
	}
	if *packet.Refusal != (apkRemovalFirstHookRefusal{Stage: "first-hook-accept", Class: "first-hook-helper-argv"}) {
		return errors.New("original traced argv refusal lost its exact stage or class")
	}
	// The caller now uses the ordinary authenticated AbortAndRetain flow,
	// including the original supervisor wait, pidfd probes and final ECHILD.
	return nil
}

func apkFirstHookTestServeEarlyRefusal(t *testing.T, ctx context.Context, stop *apkRemovalFamilyLockStop, input *apkRemovalConfirmationInput, socket *os.File) {
	t.Helper()
	keeper, err := observeAPKNativeProcess(ctx, os.Getppid())
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.PidfdOpen(keeper.PID, 0)
	if err != nil {
		t.Fatal(err)
	}
	handle := os.NewFile(uintptr(fd), "original-inert-keeper")
	defer handle.Close()
	if err := sendAPKRemovalDispatchPacket(ctx, socket, []byte("inert-tracer-ready"), nil); err != nil {
		t.Fatal(err)
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, socket, keeper, handle, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer received.Close()
	var request apkRemovalFirstHookExchange
	if err := decodeAPKTransitionJSON(received.raw, &request); err != nil || request.Binding.Intent.Supervisor != stop.supervisor {
		t.Fatal("inert keeper request differs from original supervisor", err)
	}
	converted, err := net.FileListener(received.files[0])
	if err != nil {
		t.Fatal(err)
	}
	listener := converted.(*net.UnixListener)
	listener.SetUnlinkOnClose(false)
	f := &apkRemovalFirstHookSupervisor{stop: stop, listener: listener}
	f.owner = f
	b := &apkRemovalGuardedSupervisorBootstrap{socket: socket, keeperHandle: handle, keeper: keeper, supervisor: stop.supervisor, firstHook: f, packet: apkRemovalGuardedBootstrapPacket{Challenge: request.Binding.Intent.Challenge}}
	b.owner = b
	if n, err := input.write.Write([]byte{'G'}); err != nil || n != 1 {
		t.Fatal("inert native release failed", err)
	}
	conn, err := f.acceptHelper(ctx)
	if conn != nil || err == nil || ctx.Err() != nil {
		t.Fatal("listener missed the original tracer refusal before its deadline", conn, err)
	}
	controlled, refusal := b.refuseFirstHook(ctx, request, apkRemovalPreparationStageFailure("first-hook-accept", err))
	if !controlled || !errors.Is(refusal, err) {
		t.Fatal("original keeper abort did not follow the tracer refusal", controlled, refusal)
	}
	cleanup, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	final := stop.family.Close(cleanup)
	if !final.Record.CleanupComplete || !final.Record.OriginalGroupsReaped || !final.Record.WaitChildrenExhausted {
		t.Fatal("family notification was mistaken for full reaping", final.Err)
	}
	if err := f.closeAfterReaping(cleanup); err != nil {
		t.Fatal(err)
	}
}

func TestAPKFirstHookListenerRequiresLiveTraceAndCaller(t *testing.T) {
	for _, mode := range []string{"connected", "refused-with-queued-connection", "caller-canceled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			trace, end := context.WithCancelCause(context.Background())
			defer end(nil)
			address := &net.UnixAddr{Name: "@syswarden-first-hook-fixture-" + strconv.Itoa(os.Getpid()), Net: "unixpacket"}
			listener, err := net.ListenUnix("unixpacket", address)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			f := &apkRemovalFirstHookSupervisor{stop: &apkRemovalFamilyLockStop{family: &apkRemovalFamilyController{traceLifetime: trace}}, listener: listener}
			var want error
			if mode == "caller-canceled" {
				cancel()
				want = context.Canceled
			} else {
				conn, err := net.DialUnix("unixpacket", nil, address)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if mode == "refused-with-queued-connection" {
					want = errors.New("inert trace refusal")
					end(want)
				}
			}
			accepted, err := f.acceptHelper(ctx)
			if accepted != nil {
				defer accepted.Close()
			}
			if !errors.Is(err, want) || (accepted == nil) != (want != nil) {
				t.Fatal("listener did not preserve original wait outcome", accepted, err, want)
			}
		})
	}
}
