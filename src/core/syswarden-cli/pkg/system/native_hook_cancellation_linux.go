//go:build linux

package system

import (
	"context"
	"sync"
)

// retainNativeHookCancellation keeps the owner's child identity alive until a
// cancellation callback has finished. context.AfterFunc's stop function alone
// does not join a callback that already started. The returned function must run
// before the owner can reap its child or release other callback-owned resources.
func retainNativeHookCancellation(ctx context.Context, interrupt func()) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		interrupt()
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			if !stop() {
				<-done
			}
		})
	}
}
