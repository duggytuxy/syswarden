//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sys/unix"
)

func watchAPKRemovalOriginalOutside(ctx context.Context, fd int, cancel context.CancelFunc) <-chan error {
	done := make(chan error, 1)
	go func() {
		defer close(done)
		entry, err := apkRemovalPollFD(fd, unix.POLLIN)
		if err != nil {
			cancel()
			done <- err
			return
		}
		for {
			if ctx.Err() != nil {
				done <- nil
				return
			}
			poll := []unix.PollFd{entry}
			n, err := unix.Poll(poll, 20)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil || n != 0 {
				cancel()
				done <- errors.Join(errors.New("APK keeper lost its original outside pidfd lifetime"), err)
				return
			}
		}
	}()
	return done
}

// Once native custody exists, an operation deadline is not permission to exit
// keeper and close its OFD. Each cleanup attempt is bounded; unsuccessful real
// reaping keeps this original role alive with the same owner for another try.
func closeAPKRemovalKeeperOwnedFamily(launch *apkRemovalKeeperSupervisorLaunch) error {
	if launch == nil {
		return nil
	}
	var first error
	for {
		cleanup, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		err := launch.AbortAndClose(cleanup)
		cancel()
		if err != nil && first == nil {
			first = err
		}
		launch.state.mu.Lock()
		closed := launch.state.owner == launch && launch.state.closed
		launch.state.mu.Unlock()
		if closed {
			return errors.Join(first, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Configuration publication and cron writer custody remain owned through the
// original family's actual reaping. A deadline does not discard a partial
// owner, and closure never uses a serialized outcome or a fresh source owner.
func closeAPKRemovalKeeperConsumers(consumers *apkRemovalConsumerCustody) error {
	if consumers == nil {
		return nil
	}
	var first error
	for {
		cleanup, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		err := consumers.CloseAfterReaping(cleanup)
		cancel()
		if err != nil && first == nil {
			first = err
		}
		if consumers.Closed() {
			return errors.Join(first, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func runAPKRemovalKeeperEntryRole(parent context.Context) (result error) {
	bootstrap, cancelBootstrap := context.WithTimeout(parent, 120*time.Second)
	defer cancelBootstrap()
	b, err := receiveAPKRemovalKeeperEntry(bootstrap)
	if err != nil {
		return err
	}
	lifetime, cancelLifetime, err := apkRemovalPreparationRoleContext(parent, bootstrap, b.packet.Preparation)
	if err != nil {
		return errors.Join(err, b.close())
	}
	defer cancelLifetime()
	ctx, cancel := context.WithCancel(lifetime)
	watch := watchAPKRemovalOriginalOutside(ctx, int(b.outsideHandle.Fd()), cancel)
	var launch *apkRemovalKeeperSupervisorLaunch
	var kept *apkRemovalKeeperStoppedLock
	var consumers *apkRemovalConsumerCustody
	closedFamily := false
	closedConsumers := false
	abortConsumed := false
	defer func() {
		if !closedFamily {
			result = errors.Join(result, closeAPKRemovalKeeperOwnedFamily(launch))
		}
		if !closedConsumers {
			result = errors.Join(result, closeAPKRemovalKeeperConsumers(consumers))
		}
		cancel()
		result = errors.Join(result, <-watch, b.close())
	}()
	if err := sendAPKRemovalKeeperEntryControl(ctx, b.socket, b.control("ready")); err != nil {
		return err
	}
	control, err := receiveAPKRemovalKeeperEntryControl(ctx, b.socket, b.outsideHandle, b.outside, b.outside, b.keeper, b.packet.Challenge)
	if err != nil || control.Operation != "start" {
		return errors.Join(errors.New("APK keeper did not receive original start control"), err)
	}
	launch, kept, result = startAPKRemovalKeeperStoppedNative(ctx, b.sourceOwner)
	if result == nil {
		if err := kept.Revalidate(ctx); err != nil {
			result = err
		} else {
			// This actual same-generation owner holds only configuration
			// publication and cron writers. Its image/process observations do
			// not grant full exclusion, installed origin, mutation or resume.
			consumers, result = holdAPKRemovalConsumerCustody(ctx, launch, kept)
		}
		if result == nil {
			result = consumers.Revalidate(ctx)
		}
		if result == nil {
			// Capture registered package state only while this original keeper
			// still owns the stopped native OFD and same consumer generation.
			result = kept.RetainOriginalSnapshot(ctx, consumers)
		}
		if result == nil {
			// The same live supervisor retains the actual original sealed
			// descriptor. This transport grants neither resume nor mutation.
			result = kept.SendOriginalSnapshot(ctx)
		}
		if result == nil {
			held := b.control("held")
			held.Supervisor, held.Native = launch.supervisor, kept.offer.Native
			result = sendAPKRemovalKeeperEntryControl(ctx, b.socket, held)
		}
	}
	if result == nil {
		request, requestErr := receiveAPKRemovalConfigurationRequest(ctx, b)
		if requestErr != nil {
			result = requestErr
		} else if request == nil {
			// Only the exact authenticated original abort produces nil,nil.
			abortConsumed = true
		} else {
			result = consumers.SendConfigurationReference(ctx, b, request)
			if result == nil && b.sourceOwner.preparation != nil {
				abortConsumed, result = runAPKRemovalKeeperPreparation(ctx, b, consumers)
			} else if result == nil {
				control, err = receiveAPKRemovalKeeperEntryControl(ctx, b.socket, b.outsideHandle, b.outside, b.outside, b.keeper, b.packet.Challenge)
				if err != nil || control.Operation != "abort" {
					result = errors.Join(errors.New("APK keeper supports only original abort after configuration reference"), err)
				} else {
					abortConsumed = true
				}
			}
		}
	}
	result = errors.Join(result, closeAPKRemovalKeeperOwnedFamily(launch))
	closedFamily = true
	result = errors.Join(result, closeAPKRemovalKeeperConsumers(consumers))
	closedConsumers = true
	if ctx.Err() != nil {
		return errors.Join(result, ctx.Err())
	}
	closed := b.control("closed")
	closed.Status = "aborted"
	if result != nil {
		closed.Status = "refused"
	}
	if err := sendAPKRemovalKeeperEntryControl(ctx, b.socket, closed); err != nil {
		return errors.Join(result, err)
	}
	// Keep the original peer alive while outside validates actual credentials.
	// This finish handshake releases only the already-reaped keeper role.
	control, err = receiveAPKRemovalKeeperEntryControl(ctx, b.socket, b.outsideHandle, b.outside, b.outside, b.keeper, b.packet.Challenge)
	if err == nil && control.Operation == "abort" && !abortConsumed {
		// A post-offer refusal may race the outside's first abort. The
		// already-reaped family cannot act on it; consume it at most once
		// before the exact finish handshake, never as a new operation.
		control, err = receiveAPKRemovalKeeperEntryControl(ctx, b.socket, b.outsideHandle, b.outside, b.outside, b.keeper, b.packet.Challenge)
	}
	if err != nil || control.Operation != "finish" {
		return errors.Join(result, errors.New("APK keeper original closure handshake failed"), err)
	}
	return result
}
