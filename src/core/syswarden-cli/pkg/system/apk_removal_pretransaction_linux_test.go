//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalPretransactionRequiresOriginalStartup(t *testing.T) {
	for _, kind := range []string{"matching", "missing", "foreign-root", "foreign-profile", "foreign-runtime", "foreign-startup", "unbound-startup", "self-reported-runtime"} {
		t.Run(kind, func(t *testing.T) {
			inputs := apkRemovalProfileFixture()
			profile, err := bindAPKRemovalRuntimeProfile(inputs)
			if err != nil {
				t.Fatal(err)
			}
			plan := apkRemovalBarrierPlan{RuntimeSHA256: profile.InputsSHA256, StartupSHA256: strings.Repeat("a", 64)}
			startup := &apkRemovalStartupCustody{loader: &apkRemovalLoaderCustody{root: "/"}, proof: apkRemovalStartupObservation{Profile: profile, InputsSHA256: plan.StartupSHA256}}
			switch kind {
			case "missing":
				startup = nil
			case "foreign-root":
				startup.loader.root = "/other"
			case "foreign-profile":
				startup.proof.Profile.Profile = "unreviewed"
			case "foreign-runtime":
				plan.RuntimeSHA256 = strings.Repeat("b", 64)
			case "foreign-startup":
				plan.StartupSHA256 = strings.Repeat("b", 64)
			case "unbound-startup":
				plan.StartupSHA256, startup.proof.InputsSHA256 = "", ""
			case "self-reported-runtime":
				inputs[1].File.SHA256 = strings.Repeat("b", 64)
				plan.RuntimeSHA256, err = apkRemovalRuntimeBindingsDigest(inputs)
				if err != nil {
					t.Fatal(err)
				}
				startup.proof.Profile.InputsSHA256 = plan.RuntimeSHA256
			}
			err = attestAPKRemovalPretransactionStartup("/", plan, inputs, startup)
			if (err == nil) != (kind == "matching") {
				t.Fatal(kind, err)
			}
		})
	}
}

func TestAPKRemovalPretransactionNoAuthorityCannotSendOrArm(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	reader := os.NewFile(uintptr(pair[0]), "inert-pretransaction-reader")
	writer := os.NewFile(uintptr(pair[1]), "inert-pretransaction-writer")
	defer reader.Close()
	defer writer.Close()
	keeper := &apkRemovalPretransactionKeeper{}
	if err := keeper.SendHandoff(t.Context(), writer); err == nil || !keeper.sent {
		t.Fatal("missing custody reached readiness", err)
	}
	if err := keeper.SendHandoff(t.Context(), writer); err == nil {
		t.Fatal("failed readiness was replayed")
	}
	if n, _, _, _, err := unix.Recvmsg(pair[0], make([]byte, 8192), nil, unix.MSG_DONTWAIT); n > 0 || !errors.Is(err, unix.EAGAIN) {
		t.Fatal("refusal emitted a readiness packet", n, err)
	}
	for _, ctx := range []context.Context{nil, t.Context()} {
		if got, err := holdAPKRemovalPretransaction(ctx, "/", apkRemovalBarrierPlan{}, nil, nil, nil, apkNativeProcess{}, nil); got != nil || err == nil {
			t.Fatal("incomplete keeper accepted", got, err)
		}
		if got, err := armAPKRemovalPretransactionObserver(ctx, "/", reader, nil, apkNativeProcess{}, apkRemovalBarrierPlan{}, nil, nil, nil); got != nil || err == nil {
			t.Fatal("unauthenticated observer accepted", got, err)
		}
	}
}

func TestAPKRemovalPretransactionKeepsResourcesUntilOriginalReaping(t *testing.T) {
	// Real child pidfds and a real exclusive flock exercise resource lifetime.
	// This synthetic owner does not authenticate a native process tree or runtime.
	evidenceHost, evidenceDigest, evidencePath := apkRemovalStoredFixture(t, "syswarden-base")
	originalEvidence, err := readSystemTestFileAt(evidencePath, "original.json")
	if err != nil {
		t.Fatal(err)
	}
	lockDirectory := t.TempDir()
	file, err := openSystemTestFileAt(lockDirectory, "held-lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	c := &apkRemovalPretransactionKeeper{lock: &apkRemovalNativeLockCustody{file: file}, failed: true}
	defer func() { _ = c.closeReferences(false) }()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var commands []*exec.Cmd
	var inputs []io.WriteCloser
	for range 3 {
		command := exec.CommandContext(t.Context(), self, "-test.run=^TestAPKRemovalKeeperExitHelper$", "-test.timeout=15s") // #nosec G204 -- Fixed inert helper in this exact test executable.
		command.Env = append(os.Environ(), "SYSWARDEN_TEST_KEEPER_EXIT=inert-v1")
		command.WaitDelay = time.Second
		input, err := command.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = command.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = input.Close()
			if command.ProcessState == nil {
				_ = command.Process.Kill()
				_ = command.Wait()
			}
		})
		fd, err := unix.PidfdOpen(command.Process.Pid, 0)
		if err != nil {
			t.Fatal(err)
		}
		c.handles = append(c.handles, os.NewFile(uintptr(fd), "inert-original-role"))
		commands, inputs = append(commands, command), append(inputs, input)
	}
	conflict := func(want bool) {
		t.Helper()
		other, err := openSystemTestFileAt(lockDirectory, "held-lock", os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		err = unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if want && !errors.Is(err, unix.EWOULDBLOCK) || !want && err != nil {
			t.Fatal("unexpected resource exclusion", want, err)
		}
	}
	for i := range commands {
		if err := c.CloseAfterReaping(t.Context()); err == nil || c.closed {
			t.Fatal("live or only partly reaped family released custody", i, err)
		}
		conflict(true)
		if err = errors.Join(inputs[i].Close(), commands[i].Wait()); err != nil {
			t.Fatal(err)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.CloseAfterReaping(cancelled); !errors.Is(err, context.Canceled) || c.closed {
		t.Fatal("cancelled operation released retained custody", err)
	}
	conflict(true)
	cleanup, finishCleanup := context.WithTimeout(t.Context(), time.Second)
	defer finishCleanup()
	// The synthetic owner lacks native and startup attestation. Their failures
	// remain errors while fully reaped roles allow safe descriptor release.
	if err := c.CloseAfterReaping(cleanup); err == nil || !c.closed {
		t.Fatal("closure concealed missing attestation or leaked resources", err)
	}
	conflict(false)
	if err := c.CloseAfterReaping(t.Context()); err != nil {
		t.Fatal("closed owner was not idempotent", err)
	}
	currentEvidence, err := readSystemTestFileAt(evidencePath, "original.json")
	if err != nil || string(currentEvidence) != string(originalEvidence) {
		t.Fatal("bounded cleanup changed original evidence", err)
	}
	review, err := inspectAPKRemovalRecoveryAt(t.Context(), evidenceHost, evidenceDigest)
	if err != nil || review == nil || !review.RecoveryRequired || review.MutationAuthorized {
		t.Fatal("bounded cleanup cleared or authorized recovery debt", review, err)
	}
}

func TestAPKRemovalPretransactionObserverRetainsSeparateRecoveryBoundary(t *testing.T) {
	// This uses independently signed component originals and real reaped handles,
	// not native pretransaction admission. The supplied consumer guard is a fixture.
	f, bridge := apkHostRecoveryBridgeFixture(t, false)
	o := &apkRemovalPretransactionObserver{bridge: bridge, failed: true}
	defer o.Close()
	if _, err := o.OriginalSHA256(t.Context()); err == nil {
		t.Fatal("failed live observation retained readiness authority")
	}
	if _, err := o.BeginHostRestoration(t.Context(), f.original.keys, nil); err == nil || o.recoveryStarted {
		t.Fatal("missing consumer custody consumed recovery", err)
	}
	checks := 0
	session, err := o.BeginHostRestoration(t.Context(), f.original.keys, func(context.Context) error { checks++; return nil })
	if err != nil || session == nil || checks == 0 {
		t.Fatal("original bridge did not enter independent loss recovery", err)
	}
	if _, err := o.BeginHostRestoration(t.Context(), f.original.keys, func(context.Context) error { return nil }); err == nil {
		t.Fatal("recovery owner was replayed")
	}
	if _, err := o.OriginalSHA256(t.Context()); err == nil {
		t.Fatal("recovery was confused with live readiness")
	}
	if other, err := openAPKDatabaseLock(t.Context(), f.host, &f.journal.record.Plan.Lock, true); other != nil || !errors.Is(err, unix.EWOULDBLOCK) {
		if other != nil {
			_ = other.Close()
		}
		t.Fatal("observer lost fresh recovery exclusion", err)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Review(t.Context()); err == nil {
		t.Fatal("closed observer retained recovery authority")
	}
	review, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), f.host, f.journal.digest, f.original.keys)
	if err != nil || review.MutationAuthorized || !review.RecoveryRequired {
		t.Fatal("resource closure was reported as removal completion", review, err)
	}
}
