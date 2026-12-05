//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"

	"golang.org/x/sys/unix"
)

// The original keeper issuer constructs this around its own started command,
// source owner and process handle. Decoded identities cannot construct it. The
// public uninstall route still has no admitted source/keeper entry.
type apkRemovalKeeperSupervisorLaunch struct {
	keeper, supervisor apkNativeProcess
	supervisorHandle   *os.File
	socket             *os.File
	startup            *apkRemovalStartupCustody
	inputs             []apkRemovalRuntimeBinding
	selected           apkRemovalNativeIdentity
	nativeIdentity     nativeActivationRuntimeFile
	sourceIdentity     nativeActivationRuntimeFile
	boot               string
	source             *apkRemovalLaunchSource
	challenge          string
	command            *exec.Cmd
	done               chan struct{}
	waitErr            error
	state              *apkRemovalKeeperSupervisorLaunchState
}

type apkRemovalKeeperSupervisorLaunchState struct {
	mu                  sync.Mutex
	owner               *apkRemovalKeeperSupervisorLaunch
	command             *exec.Cmd
	process             *os.Process
	nativeLockAttempted bool
	nativeLockOwner     *apkRemovalKeeperStoppedLock
	consumerOwner       *apkRemovalConsumerCustody
	failed, closed      bool
	abortAttempted      bool
	childrenReaped      bool
	reapErr             error
	ownerTID            int
	threadLocked        bool
	releaseReady        bool
	releaseErr          error
	closeErr            error
}

func (l *apkRemovalKeeperSupervisorLaunch) checkNativeLockPeer(ctx context.Context) error {
	if l == nil || l.state == nil || l.state.owner != l || l.state.failed || l.state.closed || ctx == nil || l.command == nil || l.command.Process == nil || l.state.command != l.command || l.state.process != l.command.Process || l.command.Process.Pid != l.supervisor.PID || l.done == nil || l.supervisorHandle == nil || l.socket == nil || l.startup == nil {
		return errors.New("APK keeper lacks its actual original supervisor launch owner")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !l.state.threadLocked || l.state.ownerTID != unix.Gettid() {
		return errors.New("APK keeper launch lost its original child-creating thread")
	}
	select {
	case <-l.done:
		return errors.New("APK keeper original supervisor launch has completed")
	default:
	}
	if l.keeper.PID != os.Getpid() || l.supervisor.ParentPID != l.keeper.PID || l.supervisor.Executable != l.sourceIdentity || l.keeper.Executable != l.sourceIdentity {
		return errors.New("APK keeper original launch ancestry or source differs")
	}
	if l.source == nil || l.source.launch != l || l.source.creator != l.keeper || l.source.sourceIdentity != l.sourceIdentity || l.source.nativeIdentity != l.nativeIdentity || l.source.startup != l.startup || l.source.boot != l.boot {
		return errors.New("APK keeper launch lost its original concrete signed source")
	}
	if err := l.source.check(ctx); err != nil {
		return err
	}
	current, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || current != l.keeper {
		return errors.Join(errors.New("APK keeper original process changed"), err)
	}
	if err := validateAPKRemovalProcessHandle(ctx, l.supervisorHandle, l.supervisor); err != nil {
		return err
	}
	if _, err := attestAPKRemovalKeeperSocket(l.socket, true); err != nil {
		return err
	}
	profile, err := bindAPKRemovalRuntimeProfile(l.inputs)
	if err != nil || l.startup.loader == nil || l.startup.loader.root != "/" || l.startup.proof.Profile != profile {
		return errors.Join(errors.New("APK keeper launch runtime custody differs"), err)
	}
	if _, err := apkRemovalStoppedNativeArguments(l.selected.PackageName); err != nil {
		return err
	}
	found := false
	for _, input := range l.inputs {
		if input.Path == "/sbin/apk" {
			found = input.File == l.nativeIdentity
		}
	}
	if !found {
		return errors.New("APK keeper launch native image is not its retained runtime")
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != l.boot {
		return errors.Join(errors.New("APK keeper launch original boot changed"), err)
	}
	return l.startup.Revalidate(ctx)
}

func (l *apkRemovalKeeperSupervisorLaunch) claimNativeLock(ctx context.Context, claimant *apkRemovalKeeperStoppedLock) (result error) {
	if l == nil || l.state == nil || claimant == nil {
		return errors.New("APK keeper launch ownership is absent")
	}
	l.state.mu.Lock()
	defer l.state.mu.Unlock()
	if l.state.owner != l || l.state.nativeLockAttempted {
		return errors.New("APK keeper stopped-lock attempt is one-shot")
	}
	l.state.nativeLockAttempted = true
	l.state.nativeLockOwner = claimant
	defer func() {
		if result != nil {
			l.state.failed = true
		}
	}()
	return l.checkNativeLockPeer(ctx)
}

func (l *apkRemovalKeeperSupervisorLaunch) revalidateNativeLockPeer(ctx context.Context) (result error) {
	if l == nil || l.state == nil {
		return errors.New("APK keeper launch ownership is absent")
	}
	l.state.mu.Lock()
	defer l.state.mu.Unlock()
	defer func() {
		if result != nil {
			l.state.failed = true
		}
	}()
	return l.checkNativeLockPeer(ctx)
}
