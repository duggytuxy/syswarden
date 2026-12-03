//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"reflect"
)

// This internal resumed observer owns fresh exclusion, not the former keeper's
// lost custody. Protected evidence of prior kernel reaping is necessary but not
// sufficient: same boot, original package state/hooks, authenticated originals,
// a new exclusive native lease and independent consumer exclusion are required.
// It performs no service activation, live-rule replay or terminal debt closure.
type apkRemovalHostResume struct {
	host           string
	store          *apkRemovalStore
	journal        *apkRemovalKeeperJournal
	lease          *apkRemovalKeeperRecoveryLease
	restorer       *apkRemovalHostRestorer
	checkConsumers func(context.Context) error
	originalRoles  *apkRemovalOriginalRolesReceipt
	closed         bool
}

func resumeAPKRemovalHostRestoration(ctx context.Context, host, digest string, keys map[string]ed25519.PublicKey, guard func(context.Context) error) (_ *apkRemovalHostResume, result error) {
	return resumeAPKRemovalHostRestorationWithServiceScope(ctx, host, digest, keys, guard, nil)
}

func resumeAPKRemovalDormantServiceRestoration(ctx context.Context, host, digest string, keys map[string]ed25519.PublicKey, guard, checkServices func(context.Context) error) (*apkRemovalHostResume, error) {
	if checkServices == nil {
		return nil, errors.New("APK resumed runlevel restoration requires independent manager exclusion")
	}
	return resumeAPKRemovalHostRestorationWithServiceScope(ctx, host, digest, keys, guard, checkServices)
}

func resumeAPKRemovalHostRestorationWithServiceScope(ctx context.Context, host, digest string, keys map[string]ed25519.PublicKey, guard, checkServices func(context.Context) error) (_ *apkRemovalHostResume, result error) {
	if ctx == nil || !validSHA256(digest) || guard == nil {
		return nil, errors.New("APK resumed restoration requires exact original and independent exclusion")
	}
	s := &apkRemovalHostResume{host: host, checkConsumers: guard}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.Close())
		}
	}()
	var err error
	s.store, err = openAPKRemovalStore(ctx, host, false)
	if err != nil {
		return nil, err
	}
	s.journal, err = reopenAPKRemovalKeeperJournal(ctx, filepath.Join(s.store.paths[3], digest), digest)
	if err != nil {
		return nil, err
	}
	j := s.journal
	if err = j.authenticateRelease(ctx, keys); err != nil {
		return nil, err
	}
	receipt, err := j.readOriginalRoles(ctx)
	if err != nil {
		return nil, err
	}
	s.originalRoles = receipt
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != receipt.Observation.BootID {
		return nil, errors.Join(errors.New("APK resumed restoration requires original boot"), err)
	}
	if err = guard(ctx); err != nil {
		return nil, err
	}
	lock, err := openAPKDatabaseLock(ctx, host, &j.record.Plan.Lock, true)
	if err != nil {
		return nil, err
	}
	s.lease = &apkRemovalKeeperRecoveryLease{lock: lock, Observation: receipt.Observation}
	if err = s.check(ctx); err != nil {
		return nil, err
	}
	// The publisher independently checks exact original database/world bytes,
	// retained runtime and all host entries before returning a review.
	s.restorer, err = openAPKRemovalHostRestorerWithServiceScope(ctx, j, host, s.lease, keys, s.checkCustody, checkServices)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// The publisher owns complete journal sweeps around each host observation and
// publication boundary. Its live-custody callback must not recursively sweep the
// same payload. Public session entry points still request a complete sweep.
func (s *apkRemovalHostResume) check(ctx context.Context) error {
	if err := s.checkCustody(ctx); err != nil {
		return err
	}
	if err := s.journal.Revalidate(ctx); err != nil {
		return err
	}
	return s.checkCustody(ctx)
}

func (s *apkRemovalHostResume) checkCustody(ctx context.Context) error {
	if s == nil || s.closed || ctx == nil || s.store == nil || s.journal == nil || s.lease == nil || s.checkConsumers == nil || s.originalRoles == nil {
		return errors.New("APK resumed restoration custody is closed or incomplete")
	}
	if err := s.store.Revalidate(ctx); err != nil {
		return err
	}
	if err := s.lease.Revalidate(ctx); err != nil {
		return err
	}
	// The receipt was fully decoded and authenticated when this observer opened.
	// Rehash its exact held leaf on every custody check; never accept a new inode,
	// modified bytes or a replacement receipt merely because its values match.
	if _, ok := s.journal.leaves[apkRemovalReapedLeaf]; !ok {
		return errors.New("APK original-role receipt custody is unavailable")
	}
	if err := s.journal.checkLeaf(ctx, apkRemovalReapedLeaf); err != nil {
		return err
	}
	receipt := s.originalRoles
	if receipt.Observation != s.lease.Observation {
		return errors.New("APK original-role receipt changed during recovery")
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != receipt.Observation.BootID {
		return errors.Join(errors.New("APK resumed restoration boot changed"), err)
	}
	hooks, err := captureAPKRemovalHooks(ctx, s.host, &s.journal.record.Plan.Gate)
	if err != nil || !reflect.DeepEqual(hooks, &s.journal.record.Plan.Hooks) {
		return errors.Join(errors.New("APK resumed restoration hook custody changed"), err)
	}
	if err := s.checkConsumers(ctx); err != nil {
		return err
	}
	return s.journal.checkLeaf(ctx, apkRemovalReapedLeaf)
}

func (s *apkRemovalHostResume) Review(ctx context.Context) ([]byte, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	if s.restorer == nil {
		return nil, errors.New("APK resumed restoration review is unavailable")
	}
	return s.restorer.reviewCurrent(ctx)
}

func (s *apkRemovalHostResume) Apply(ctx context.Context, approval string) (result error) {
	defer func() {
		if result != nil {
			result = errors.Join(result, s.Close())
		}
	}()
	if err := s.check(ctx); err != nil {
		return err
	}
	if s.restorer == nil {
		return errors.New("APK resumed restoration publisher is unavailable")
	}
	if err := s.restorer.Apply(ctx, approval); err != nil {
		return err
	}
	return s.check(ctx)
}

func (s *apkRemovalHostResume) Close() error {
	if s == nil || s.closed {
		return nil
	}
	s.closed = true
	result := errors.Join(s.restorer.Close(), s.lease.Close())
	if s.journal != nil {
		result = errors.Join(result, s.journal.Close())
	}
	if s.store != nil {
		result = errors.Join(result, s.store.Close())
	}
	return result
}
