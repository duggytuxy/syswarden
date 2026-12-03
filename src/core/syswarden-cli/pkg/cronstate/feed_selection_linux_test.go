//go:build linux

package cronstate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDisabledFeedCreatesNoScheduleAndPreservesHA(t *testing.T) {
	reader := &testLegacyReader{}
	options, directory := testCronOptions(t, reader)
	if err := DisableFeed(options); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(ownedPath(directory)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("empty selection created a schedule", err)
	}
	admin := filepath.Join(directory, "administrator")
	adminBytes := []byte("17 * * * * root /usr/local/sbin/administrator-job\n")
	if err := os.WriteFile(admin, adminBytes, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(admin)
	if err != nil {
		t.Fatal(err)
	}
	options.RandomMinute = func() (int, error) { return 23, nil }
	if _, err := ReconcileFeed(options); err != nil {
		t.Fatal(err)
	}
	if err := ReconcileHA(options, true); err != nil {
		t.Fatal(err)
	}
	if _, err := PreflightSelected(options, false, true); err != nil {
		t.Fatal(err)
	}
	if err := DisableFeed(options); err != nil {
		t.Fatal(err)
	}
	inspection, err := Inspect(options)
	if err != nil || inspection.OwnedFeed || !inspection.OwnedHA {
		t.Fatal("feed retirement changed HA", inspection, err)
	}
	if got := readOwned(t, directory); strings.Contains(got, "update-feeds") || strings.Count(got, "ha-sync") != 1 {
		t.Fatal("unexpected retained schedule", got)
	}
	after, err := os.Stat(admin)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.ModTime() != after.ModTime() {
		t.Fatal("administrator schedule changed", err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	raw, err := root.ReadFile("administrator")
	if err != nil || string(raw) != string(adminBytes) {
		t.Fatal("administrator schedule bytes changed", err)
	}
	if err := DisableFeed(options); err != nil {
		t.Fatal("idempotent disable", err)
	}
}

func TestDisabledFeedRefusesLegacyAndChangedOwnedState(t *testing.T) {
	t.Run("legacy", func(t *testing.T) {
		reader := &testLegacyReader{content: legacyFeed(19), present: true}
		options, directory := testCronOptions(t, reader)
		if _, err := PreflightSelected(options, false, false); err == nil {
			t.Fatal("legacy feed passed disabled selection preflight")
		}
		if err := DisableFeed(options); err == nil {
			t.Fatal("legacy feed was silently retired")
		}
		if reader.content != legacyFeed(19) {
			t.Fatal("root crontab changed")
		}
		if _, err := os.Lstat(ownedPath(directory)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("legacy refusal created owned state", err)
		}
	})
	t.Run("administrator edit", func(t *testing.T) {
		reader := &testLegacyReader{}
		options, directory := testCronOptions(t, reader)
		options.RandomMinute = func() (int, error) { return 31, nil }
		if _, err := ReconcileFeed(options); err != nil {
			t.Fatal(err)
		}
		changed := readOwned(t, directory) + "17 * * * * root /usr/local/sbin/administrator-job\n"
		replaceTestFile(t, ownedPath(directory), []byte(changed), 0644)
		if err := DisableFeed(options); err == nil {
			t.Fatal("modified shared schedule was removed")
		}
		if readOwned(t, directory) != changed {
			t.Fatal("modified shared schedule changed")
		}
	})
}

func TestDisabledFeedRecoversActualSIGKILLWithoutRemovingHA(t *testing.T) {
	for _, point := range []string{"cron-transaction-mutated:update", "cron-transaction-committed"} {
		t.Run(point, func(t *testing.T) {
			reader := &testLegacyReader{}
			options, directory := testCronOptions(t, reader)
			options.RandomMinute = func() (int, error) { return 37, nil }
			if _, err := ReconcileFeed(options); err != nil {
				t.Fatal(err)
			}
			if err := ReconcileHA(options, true); err != nil {
				t.Fatal(err)
			}
			runCronSIGKILLHelper(t, options.RootPath, "disable-feed", point)
			if _, err := Inspect(options); err == nil {
				t.Fatal("interrupted retirement was accepted as complete")
			}
			if err := DisableFeed(options); err != nil {
				t.Fatal(err)
			}
			result, err := Inspect(options)
			if err != nil || result.OwnedFeed || !result.OwnedHA {
				t.Fatal("recovered feed retirement lost HA", result, err)
			}
			if strings.Contains(readOwned(t, directory), "update-feeds") {
				t.Fatal("retired feed returned")
			}
		})
	}
}
