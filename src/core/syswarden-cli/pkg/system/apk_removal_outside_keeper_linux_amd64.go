//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

type apkRemovalOutsideKeeperLaunch struct {
	state           *apkRemovalOutsideKeeperState
	source          *apkRemovalLaunchSource
	outside, keeper apkNativeProcess
	socket, handle  *os.File
	command         *exec.Cmd
	done            chan struct{}
	waitErr         error
	challenge       string
}

type apkRemovalOutsideKeeperState struct {
	preparation                                     *apkRemovalOutsidePreparation
	preparationErr                                  error
	configuration                                   *apkRemovalConfigurationReference
	configurationErr                                error
	abortDelivered                                  bool
	operationMu                                     sync.Mutex
	mu                                              sync.Mutex
	owner                                           *apkRemovalOutsideKeeperLaunch
	command                                         *exec.Cmd
	process                                         *os.Process
	startAttempted, held, closedReceipt, finishSent bool
	releaseReady, closed                            bool
	releaseErr, closeErr                            error
	refused                                         bool
}

func (l *apkRemovalOutsideKeeperLaunch) originalSourceCanClose(source *apkRemovalLaunchSource) bool {
	if l == nil || l.state == nil {
		return false
	}
	l.state.mu.Lock()
	defer l.state.mu.Unlock()
	return l.state.owner == l && l.source == source && source.keeperLaunch == l && l.state.releaseReady
}

func (l *apkRemovalOutsideKeeperLaunch) control(operation string) apkRemovalKeeperEntryControl {
	return apkRemovalKeeperEntryControl{Schema: apkRemovalKeeperEntryControlSchema, Operation: operation, Challenge: l.challenge, Outside: l.outside, Keeper: l.keeper}
}

// The actual outside starts its own disposable keeper from retained signed
// source and archive descriptors. No native OFD is ever returned to outside.
func startAPKRemovalOutsideKeeper(ctx context.Context, source *apkRemovalLaunchSource) (owned *apkRemovalOutsideKeeperLaunch, result error) {
	if ctx == nil || source == nil {
		return nil, errors.New("APK outside launch lacks its original signed source owner")
	}
	if err := source.claim(ctx); err != nil {
		return nil, err
	}
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, right.Close()) }()
	l := &apkRemovalOutsideKeeperLaunch{source: source, outside: source.creator, socket: left, done: make(chan struct{})}
	l.state = &apkRemovalOutsideKeeperState{owner: l}
	source.keeperLaunch = l
	owned = l
	l.challenge, err = apkRemovalDispatchChallenge()
	if err != nil {
		return l, err
	}
	p := apkRemovalKeeperEntryPacket{Schema: apkRemovalKeeperEntrySchema, Challenge: l.challenge, BootID: source.boot, Outside: source.creator, Source: source.sourceIdentity, Native: source.nativeIdentity, Selected: source.selected, Inputs: append([]apkRemovalRuntimeBinding(nil), source.inputs...), Version: source.original.version, Manifest: append([]byte(nil), source.original.manifest...), Signature: append([]byte(nil), source.original.signature...)}
	binding := source.sealedArchive.binding
	p.SealedArchive = &binding
	if source.preparation != nil {
		if err := source.preparation.validateSource(ctx); err != nil {
			return l, err
		}
		copy := source.preparation.record
		p.Schema, p.Preparation = apkRemovalKeeperPreparationEntrySchema, &copy
	}
	// The original owner authenticated this immutable archive with compiled trust.
	// Its exact sealed inode is passed to the keeper for independent authentication.
	if err := source.sealedArchive.check(ctx); err != nil {
		return l, err
	}
	raw, err := apkExecutionJSON(p)
	if err != nil {
		return l, err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, left, raw, nil); err != nil {
		return l, err
	}
	command := exec.Command("/proc/self/fd/3", "internal-apk-removal-role", "keeper-lock-stop") // #nosec G204 -- Actual original signed descriptor and fixed private keeper role.
	command.Dir = "/"
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	command.ExtraFiles = []*os.File{source.source, right, source.native, source.archive}
	// An independent group avoids terminal group signals. Keeper deliberately
	// has no parent-death kill; its original outside pidfd drives safe abort.
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	l.command, l.state.command = command, command
	if err := source.check(ctx); err != nil {
		return l, err
	}
	if err := command.Start(); err != nil {
		return l, err
	}
	l.state.process = command.Process
	// No waiter runs before this original pidfd acquisition. An exited child
	// remains unreaped here, so its numeric PID cannot substitute another owner.
	fd, err := unix.PidfdOpen(command.Process.Pid, 0)
	go func() { l.waitErr = command.Wait(); close(l.done) }()
	if err != nil {
		return l, err
	}
	l.handle = os.NewFile(uintptr(fd), "apk-outside-original-keeper")
	l.keeper, err = observeAPKNativeProcess(ctx, command.Process.Pid)
	if err != nil || l.keeper.ParentPID != l.outside.PID || l.keeper.Executable != source.sourceIdentity {
		return l, errors.Join(errors.New("APK outside keeper has a different original source or parent"), err)
	}
	control, err := receiveAPKRemovalKeeperEntryControl(ctx, left, l.handle, l.keeper, l.outside, l.keeper, l.challenge)
	if err != nil || control.Operation != "ready" {
		return l, errors.Join(errors.New("APK outside lacks original keeper readiness"), err)
	}
	if err := source.check(ctx); err != nil {
		return l, err
	}
	delivered, err := sendAPKRemovalKeeperEntryControlOutcome(ctx, left, l.control("start"))
	l.state.startAttempted = delivered
	if err != nil {
		return l, err
	}
	control, err = receiveAPKRemovalKeeperEntryControl(ctx, left, l.handle, l.keeper, l.outside, l.keeper, l.challenge)
	if err != nil {
		return l, err
	}
	if control.Operation == "closed" {
		l.state.closedReceipt, l.state.refused = true, true
		return l, errors.New("APK original keeper refused before held custody")
	}
	if control.Operation != "held" || control.Native.Executable != source.nativeIdentity {
		return l, errors.New("APK outside lacks original keeper held-custody notification")
	}
	l.state.held = true
	if err := l.RetainConfigurationReference(ctx); err != nil {
		return l, err
	}
	return l, nil
}

// A timeout retains this owner. Outside never kills keeper blindly, because
// that could release its OFD before the original native is actually reaped.
func (l *apkRemovalOutsideKeeperLaunch) AbortAndClose(ctx context.Context) (result error) {
	if l == nil {
		return nil
	}
	if l.state == nil || ctx == nil {
		return errors.New("APK outside keeper closure lacks original ownership")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK outside keeper closure requires a finite deadline")
	}
	l.state.operationMu.Lock()
	defer l.state.operationMu.Unlock()
	l.state.mu.Lock()
	if l.state.owner != l || l.source == nil || l.source.keeperLaunch != l || l.outside.PID != os.Getpid() {
		l.state.mu.Unlock()
		return errors.New("APK outside copied keeper owner cannot release original custody")
	}
	if l.state.closed {
		result = l.state.closeErr
		l.state.mu.Unlock()
		return result
	}
	releaseReady, process := l.state.releaseReady, l.state.process
	l.state.mu.Unlock()
	if releaseReady {
		return l.finishSourceClosure(ctx)
	}
	if process != nil {
		// A delivered request owns one outstanding response. Drain it before
		// sending abort, preserving a queued reference or original closed
		// receipt and never repeating the one-shot request on cleanup retry.
		if reference := l.state.configuration; reference != nil && reference.requestDelivered && (!reference.responseReceived || reference.responsePending != nil) {
			err := reference.drainResponse(ctx, l)
			if err != nil {
				if !reference.responseReceived || reference.responsePending != nil {
					return err
				}
				l.state.configurationErr = errors.Join(l.state.configurationErr, err)
			}
		}
		if preparation := l.state.preparation; preparation != nil && preparation.delivered && (!preparation.consumed || preparation.pending != nil) {
			err := preparation.drain(ctx, l)
			if err != nil {
				if !preparation.consumed || preparation.pending != nil {
					return err
				}
				l.state.preparationErr = errors.Join(l.state.preparationErr, err)
			}
		}
		if !l.state.startAttempted {
			// Before original start control there is no native child authority.
			// Closing only this channel causes the waiting keeper to refuse.
			if l.socket != nil {
				result = errors.Join(result, l.socket.Close())
				l.socket = nil
			}
		} else if !l.state.closedReceipt {
			if !l.state.abortDelivered {
				delivered, err := sendAPKRemovalKeeperEntryControlOutcome(ctx, l.socket, l.control("abort"))
				l.state.abortDelivered = delivered
				if err != nil {
					return err
				}
			}
			for attempts := 0; attempts < 2 && !l.state.closedReceipt; attempts++ {
				p, err := receiveAPKRemovalKeeperEntryControl(ctx, l.socket, l.handle, l.keeper, l.outside, l.keeper, l.challenge)
				if err != nil {
					return err
				}
				switch p.Operation {
				case "held":
					if p.Native.Executable != l.source.nativeIdentity {
						return errors.New("APK keeper queued held notification changed native source")
					}
					l.state.held = true
				case "closed":
					l.state.closedReceipt = true
					l.state.refused = p.Status != "aborted"
				default:
					return errors.New("APK outside received an unexpected keeper cleanup phase")
				}
			}
			if !l.state.closedReceipt {
				return errors.New("APK outside retains unresolved original keeper cleanup debt")
			}
		}
		if l.state.closedReceipt && !l.state.finishSent {
			delivered, err := sendAPKRemovalKeeperEntryControlOutcome(ctx, l.socket, l.control("finish"))
			l.state.finishSent = delivered
			if err != nil {
				return err
			}
		}
		select {
		case <-l.done:
		case <-ctx.Done():
			return errors.Join(errors.New("APK outside retains its unreaped original keeper"), ctx.Err())
		}
		if l.state.startAttempted && !l.state.closedReceipt {
			return errors.New("APK keeper exited without original-family closure evidence")
		}
		result = errors.Join(result, l.waitErr)
		if l.state.refused {
			result = errors.Join(result, errors.New("APK guarded keeper family was refused and closed"))
		}
	}
	if l.handle != nil {
		reaped, err := apkRemovalOriginalProcessReaped(ctx, l.handle)
		if err != nil || !reaped {
			return errors.Join(result, errors.New("APK outside lacks original keeper reaping"), err)
		}
		// Drop the received reference only after this same original keeper
		// is reaped, while its pidfd and source owner remain available.
		if reference := l.state.configuration; reference != nil {
			err := reference.closeAfterKeeperReaping(ctx, l)
			if !reference.closed {
				return errors.Join(result, err)
			}
			result = errors.Join(result, err)
		}
		result = errors.Join(result, l.handle.Close())
	}
	if l.socket != nil {
		result = errors.Join(result, l.socket.Close())
	}
	l.state.mu.Lock()
	l.state.releaseReady, l.state.releaseErr = true, errors.Join(result, l.state.configurationErr, l.state.preparationErr)
	l.state.mu.Unlock()
	return l.finishSourceClosure(ctx)
}

func (l *apkRemovalOutsideKeeperLaunch) finishSourceClosure(ctx context.Context) error {
	l.state.mu.Lock()
	if l.state.owner != l || !l.state.releaseReady || l.state.closed {
		l.state.mu.Unlock()
		return errors.New("APK outside final source closure lacks completed original keeper lifetime")
	}
	result := l.state.releaseErr
	l.state.mu.Unlock()
	if err := l.source.CloseAfterReaping(ctx); err != nil {
		result = errors.Join(result, err)
		l.source.state.mu.Lock()
		closed := l.source.state.closed
		l.source.state.mu.Unlock()
		if !closed {
			return result
		}
	}
	l.state.mu.Lock()
	l.state.closed, l.state.closeErr = true, result
	l.state.mu.Unlock()
	return result
}
