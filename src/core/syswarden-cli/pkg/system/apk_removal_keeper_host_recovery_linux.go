//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"reflect"
)

// This session joins original keeper-loss custody to the bounded host publisher.
// It owns the fresh native lease until Close, while the bridge continues to own
// original pidfds and retained evidence. No unchanged-host observation is written
// for a host that needed restoration. Complete service/runtime recovery and debt
// closure remain separate, and a complete independent consumer guard is required.
// Like the bridge, the session belongs to one serialized coordinator.
type apkRemovalKeeperHostRecovery struct {
	bridge         *apkRemovalKeeperBridge
	lease          *apkRemovalKeeperRecoveryLease
	restorer       *apkRemovalHostRestorer
	checkConsumers func(context.Context) error
	closed         bool
}

func (b *apkRemovalKeeperBridge) BeginHostRestoration(ctx context.Context, keys map[string]ed25519.PublicKey, checkConsumers func(context.Context) error) (_ *apkRemovalKeeperHostRecovery, result error) {
	return b.beginHostRestorationWithServiceScope(ctx, keys, checkConsumers, nil)
}

func (b *apkRemovalKeeperBridge) BeginDormantServiceRestoration(ctx context.Context, keys map[string]ed25519.PublicKey, checkConsumers, checkServices func(context.Context) error) (*apkRemovalKeeperHostRecovery, error) {
	if checkServices == nil {
		return nil, errors.New("APK dormant service restoration requires independent manager exclusion")
	}
	return b.beginHostRestorationWithServiceScope(ctx, keys, checkConsumers, checkServices)
}

func (b *apkRemovalKeeperBridge) beginHostRestorationWithServiceScope(ctx context.Context, keys map[string]ed25519.PublicKey, checkConsumers, checkServices func(context.Context) error) (_ *apkRemovalKeeperHostRecovery, result error) {
	if b == nil || b.closed || b.attempted || b.recovery == nil || b.journal == nil || checkConsumers == nil || ctx == nil {
		return nil, errors.New("APK host recovery requires unused bridge and independent consumer custody")
	}
	b.attempted = true
	s := &apkRemovalKeeperHostRecovery{bridge: b, checkConsumers: checkConsumers}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.Close())
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.recovery.host != b.host || !apkRemovalKeeperReleaseSchema(b.journal.record.Schema) {
		return nil, errors.New("APK host recovery lacks authenticated original bridge scope")
	}
	if b.store != nil {
		if err := b.store.Revalidate(ctx); err != nil {
			return nil, err
		}
	}
	if err := b.journal.Revalidate(ctx); err != nil {
		return nil, err
	}
	if err := checkConsumers(ctx); err != nil {
		return nil, err
	}
	lease, err := b.recovery.Observe(ctx)
	if err != nil {
		return nil, err
	}
	s.lease = lease
	if err = s.check(ctx); err != nil {
		return nil, err
	}
	s.restorer, err = openAPKRemovalHostRestorerWithServiceScope(ctx, b.journal, b.host, lease, keys, s.checkCustody, checkServices)
	if err != nil {
		return nil, err
	}
	if err = s.recordOriginalRoles(ctx); err != nil {
		return nil, err
	}
	b.hostRecovery = s
	return s, nil
}

// Full journal validation belongs to the outer session or host publisher.
// Keeping live role/lease checks separate prevents recursive payload sweeps.
func (s *apkRemovalKeeperHostRecovery) check(ctx context.Context) error {
	if err := s.checkCustody(ctx); err != nil {
		return err
	}
	if err := s.bridge.journal.Revalidate(ctx); err != nil {
		return err
	}
	return s.checkCustody(ctx)
}

func (s *apkRemovalKeeperHostRecovery) checkCustody(ctx context.Context) error {
	if s == nil || s.closed || ctx == nil || s.bridge == nil || s.bridge.closed || s.lease == nil || s.bridge.recovery == nil || s.bridge.journal == nil || s.checkConsumers == nil || s.bridge.recovery.closed || len(s.bridge.recovery.handles) != 4 {
		return errors.New("APK host recovery lost original bridge custody")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b := s.bridge
	if b.store != nil {
		if err := b.store.Revalidate(ctx); err != nil {
			return err
		}
	}
	if err := s.lease.Revalidate(ctx); err != nil {
		return err
	}
	for _, handle := range b.recovery.handles {
		reaped, err := apkRemovalOriginalProcessReaped(ctx, handle)
		if err != nil || !reaped {
			return errors.Join(errors.New("APK original role is not proven reaped during recovery"), err)
		}
	}
	hooks, err := captureAPKRemovalHooks(ctx, b.host, &b.recovery.plan.Gate)
	if err != nil || !reflect.DeepEqual(hooks, &b.recovery.plan.Hooks) {
		return errors.Join(errors.New("APK original hook custody changed during host recovery"), err)
	}
	return s.checkConsumers(ctx)
}

func (s *apkRemovalKeeperHostRecovery) Review(ctx context.Context) ([]byte, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	if s.restorer == nil {
		return nil, errors.New("APK host restoration review is unavailable")
	}
	return s.restorer.reviewCurrent(ctx)
}

func (s *apkRemovalKeeperHostRecovery) Apply(ctx context.Context, approval string) (result error) {
	defer func() {
		if result != nil {
			result = errors.Join(result, s.Close())
		}
	}()
	if err := s.check(ctx); err != nil {
		return err
	}
	if s.restorer == nil {
		return errors.New("APK host restoration publisher is unavailable")
	}
	if err := s.restorer.Apply(ctx, approval); err != nil {
		return err
	}
	return s.check(ctx)
}

func (s *apkRemovalKeeperHostRecovery) Close() error {
	if s == nil || s.closed {
		return nil
	}
	s.closed = true
	return errors.Join(s.restorer.Close(), s.lease.Close())
}
