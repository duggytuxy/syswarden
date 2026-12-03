//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDEBHistoryGenericRetentionUsesOriginalLeaseForReviewAndReplay(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	b := openTestDEBFinishBackend(t, dir)
	other := openTestDEBFinishBackend(t, dir)
	blocked := func() error {
		t.Helper()
		err := other.withLease(t.Context(), other.origin, func() error {
			t.Fatal("competing historical archive acquired the active retention lease")
			return nil
		})
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EACCES) {
			t.Fatal(err)
		}
		return nil
	}
	cfg, _ := operatorRetentionFixture(t)
	backups := t.TempDir()
	var digest string
	review := func() error {
		p, err := inspectOperatorConfigurationRetention(cfg)
		if err != nil {
			return err
		}
		digest, err = OperatorConfigurationRetentionPlanSHA256(p)
		return err
	}
	apply := func() error {
		_, _, err := applyOperatorConfigurationRetention(cfg, backups, digest, blocked)
		return err
	}
	for _, action := range []func() error{review, apply, apply} {
		if err := b.withRetentionLease(t.Context(), blocked, func() error {
			if err := blocked(); err != nil {
				return err
			}
			return action()
		}); err != nil {
			t.Fatal(err)
		}
	}
	// The receipt already exists. Both entry points must still stop before
	// scanning the files or returning that immutable decision.
	for _, action := range []func() error{review, apply} {
		called := false
		err := b.withRetentionLease(t.Context(), func() error {
			return errors.Join(blocked(), errDebHistoryRetentionPending)
		}, func() error {
			called = true
			return action()
		})
		if called || !errors.Is(err, errDebHistoryRetentionPending) {
			t.Fatal("pending archive allowed a retention action", err)
		}
	}
	if err := other.withLease(t.Context(), other.origin, t.Context().Err); err != nil {
		t.Fatal("generic operation retained the dpkg lock", err)
	}
}

func TestDEBHistoryUnselectedAndPriorRepairCustody(t *testing.T) {
	custody, err := openExistingPinnedServiceDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer custody.close()
	if _, err := debHistoryRetentionIndex(custody); err != nil {
		t.Fatal("prior repair without a historical selection blocked retention", err)
	}
	if err := writeDebPreparedXattr(custody.file, debHistoryAttemptAttribute, debHistoryAttempt{}); err != nil {
		t.Fatal(err)
	}
	if _, err := debHistoryRetentionIndex(custody); !errors.Is(err, errDebHistoryRetentionPending) {
		t.Fatal("interrupted publication lost its guard", err)
	}
}

func TestDEBHistoryReleasesRepairCatalogBeforeRevalidatingSelection(t *testing.T) {
	dir := t.TempDir()
	catalog, err := openExistingPinnedServiceDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.close()
	reader, err := openExistingPinnedServiceDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.close()
	index := debRepairOriginIndex{Execution: "original"}
	checks := 0
	verify := func(got debRepairOriginIndex) error {
		checks++
		if got != index {
			t.Fatal("repair index changed between discovery and verification")
		}
		if err := unix.Flock(reader.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal("original repair catalog is still held by discovery", err)
		}
		return unix.Flock(reader.fd, unix.LOCK_UN)
	}
	scan := func(count int, terminal error) func(func(debRepairOriginIndex) error) error {
		return func(selectIndex func(debRepairOriginIndex) error) error {
			if err := unix.Flock(catalog.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := unix.Flock(catalog.fd, unix.LOCK_UN); err != nil {
					t.Fatal(err)
				}
			}()
			for range count {
				if err := selectIndex(index); err != nil {
					return err
				}
			}
			return terminal
		}
	}
	if err := afterDebHistoryRetentionScan(scan(1, nil), verify); err != nil || checks != 1 {
		t.Fatal(err, checks)
	}
	if err := afterDebHistoryRetentionScan(scan(0, nil), verify); err != nil || checks != 1 {
		t.Fatal("unselected profile acquired the repair catalog", err, checks)
	}
	if err := afterDebHistoryRetentionScan(scan(2, nil), verify); err == nil || checks != 1 {
		t.Fatal("ambiguous repairs reached verification", err, checks)
	}
	if err := afterDebHistoryRetentionScan(scan(1, unix.EIO), verify); !errors.Is(err, unix.EIO) || checks != 1 {
		t.Fatal("incomplete repair inventory reached verification", err, checks)
	}
}
