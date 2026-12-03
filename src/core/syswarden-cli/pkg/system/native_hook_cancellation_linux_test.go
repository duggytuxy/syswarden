//go:build linux

package system

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNativeHookCancellationJoinsInFlightInterrupt(t *testing.T) {
	for _, owners := range []int{1, 4} {
		t.Run(map[int]string{1: "single-owner", 4: "concurrent-close"}[owners], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			var effects atomic.Int32
			join := retainNativeHookCancellation(ctx, func() {
				defer close(finished)
				close(entered)
				<-release
				effects.Add(1)
			})
			t.Cleanup(func() {
				cancel()
				unblock()
				join()
				select {
				case <-finished:
				case <-time.After(time.Second):
					t.Error("cancellation interrupt remained after test cleanup")
				}
			})
			cancel()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("cancellation interrupt did not start")
			}
			started, returned := make(chan struct{}, owners), make(chan int32, owners)
			for range owners {
				go func() {
					started <- struct{}{}
					join()
					// Releasing or reaping the owner is permitted only after this
					// return, so the interrupted operation must already be done.
					returned <- effects.Load()
				}()
			}
			for range owners {
				<-started
			}
			select {
			case observed := <-returned:
				t.Fatalf("owner custody released before the interrupt finished: %d effects", observed)
			case <-time.After(40 * time.Millisecond):
			}
			unblock()
			for range owners {
				select {
				case observed := <-returned:
					if observed != 1 {
						t.Fatal("owner returned without exactly one completed interrupt", observed)
					}
				case <-time.After(time.Second):
					t.Fatal("completed interrupt retained owner custody")
				}
			}
			join()
		})
	}
}

func TestNativeHookCancellationClosedOwnerCannotInterruptLater(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var effects atomic.Int32
	join := retainNativeHookCancellation(ctx, func() { effects.Add(1) })
	join()
	cancel()
	// Repeated cleanup must not wait for an interrupt that was prevented.
	done := make(chan struct{})
	go func() { join(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("repeated cleanup waited for a prevented interrupt")
	}
	if effects.Load() != 0 {
		t.Fatal("closed owner was interrupted")
	}
}

func TestNativeHookCancellationAlreadyCanceledJoinsCompletion(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var effects atomic.Int32
	join := retainNativeHookCancellation(ctx, func() { effects.Add(1) })
	join()
	if effects.Load() != 1 {
		t.Fatal("already canceled owner returned before its interrupt completed")
	}
}
