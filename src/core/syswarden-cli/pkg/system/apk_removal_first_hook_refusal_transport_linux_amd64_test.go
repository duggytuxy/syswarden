//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Same-process inert peers exercise real seqpacket credentials, original pidfd
// checks and the production refusal/abort exchange. They do not construct a
// signed supervisor launch or confer any native or helper phase authority.
func TestAPKFirstHookRefusalOriginalTransportAndAbort(t *testing.T) {
	for _, mode := range []string{"abort", "wrong-control", "canceled", "held-send-already-attempted"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			self, err := observeAPKNativeProcess(ctx, os.Getpid())
			if err != nil {
				t.Fatal(err)
			}
			fd, err := unix.PidfdOpen(os.Getpid(), 0)
			if err != nil {
				t.Fatal(err)
			}
			handle := os.NewFile(uintptr(fd), "inert-original-refusal-peer")
			defer handle.Close()
			left, right, err := newAPKRemovalDispatchSocketPair()
			if err != nil {
				t.Fatal(err)
			}
			defer left.Close()
			defer right.Close()
			challenge := strings.Repeat("a", 64)
			b := &apkRemovalGuardedSupervisorBootstrap{socket: left, keeper: self, supervisor: self, keeperHandle: handle, packet: apkRemovalGuardedBootstrapPacket{Challenge: challenge}}
			b.owner = b
			request := apkRemovalFirstHookExchange{Schema: apkRemovalFirstHookExchangeSchema, Operation: "advance", Binding: apkRemovalFirstHookBinding{Schema: apkRemovalFirstHookBindingSchema, Intent: apkRemovalFirstHookIntent{Challenge: challenge}}}
			original := errors.New("APK removal summary is incomplete or outside the admitted single-removal format")
			cause := apkRemovalPreparationStageFailure("first-hook-await-prompt", original)
			if mode == "held-send-already-attempted" {
				b.firstHook = &apkRemovalFirstHookSupervisor{responseAttempted: true}
				controlled, err := b.refuseFirstHook(ctx, request, cause)
				poll := []unix.PollFd{apkFixturePollFile(t, right)}
				n, pollErr := unix.Poll(poll, 0)
				if controlled || !errors.Is(err, original) || pollErr != nil || n != 0 {
					t.Fatal("held dispatch was followed by another response", controlled, err, n, pollErr)
				}
				return
			}
			type outcome struct {
				controlled bool
				err        error
			}
			done := make(chan outcome, 1)
			go func() { controlled, err := b.refuseFirstHook(ctx, request, cause); done <- outcome{controlled, err} }()
			defer func() {
				cancel()
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Error("original refusal exchange goroutine did not close")
				}
			}()
			packet, err := receiveAPKRemovalDispatchPacket(ctx, right, self, handle, 0)
			if err != nil {
				t.Fatal(err)
			}
			var response apkRemovalFirstHookExchange
			decodeErr := decodeAPKTransitionJSON(packet.raw, &response)
			validateErr := validateAPKRemovalFirstHookRefusal(response, request, packet.raw, len(packet.files))
			closeErr := packet.Close()
			if decodeErr != nil || validateErr != nil || closeErr != nil {
				t.Fatal("actual credentialed refusal was not exact", decodeErr, validateErr, closeErr)
			}
			select {
			case result := <-done:
				t.Fatal("original sender exited before authenticated abort", result.err)
			default:
			}
			if mode == "canceled" {
				cancel()
			} else {
				operation := "abort"
				if mode == "wrong-control" {
					operation = "start"
				}
				if err := sendAPKRemovalGuardedControl(ctx, right, operation, challenge, self); err != nil {
					t.Fatal(err)
				}
			}
			var result outcome
			select {
			case result = <-done:
			case <-ctx.Done():
				select {
				case result = <-done:
				case <-time.After(time.Second):
					t.Fatal("bounded refusal exchange did not finish")
				}
			}
			// Return the receipt for the deferred exact goroutine closure assertion.
			done <- result
			if !errors.Is(result.err, original) || result.controlled != (mode == "abort") {
				t.Fatal("refusal changed original cause or accepted non-abort", result.controlled, result.err)
			}
			if mode == "canceled" && !errors.Is(result.err, context.Canceled) {
				t.Fatal("cancellation was lost", result.err)
			}
		})
	}
}
