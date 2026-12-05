//go:build linux

package cronstate

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestReviewedCronRecoveryAtRealProcessKillBoundaries(t *testing.T) {
	for _, test := range []struct {
		action, point string
		feed, ha      bool
	}{
		{"create", "cron-transaction-mutated:create", false, false},
		{"create", "cron-transaction-committed", true, false},
		{"update", "cron-transaction-mutated:update", true, false},
		{"update", "cron-transaction-committed", true, true},
		{"delete", "cron-transaction-mutated:delete", true, false},
		{"delete", "cron-transaction-committed", false, false},
	} {
		t.Run(test.action+"/"+test.point, func(t *testing.T) {
			options, path := testCronOptions(t, &testLegacyReader{})
			options.RandomMinute = func() (int, error) { return 23, nil }
			if test.action != "create" {
				if _, err := ReconcileFeed(options); err != nil {
					t.Fatal(err)
				}
			}
			runCronSIGKILLHelper(t, options.RootPath, test.action, test.point)
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			before := snapshotCronLockFiles(t, root)
			plan, err := PrepareRecovery(t.Context(), options)
			if err != nil {
				t.Fatal(err)
			}
			defer plan.Close()
			if !plan.Review().Pending || plan.Review().SHA256 == "" {
				t.Fatal("incomplete recovery review")
			}
			if !reflect.DeepEqual(before, snapshotCronLockFiles(t, root)) {
				t.Fatal("review changed recovery evidence")
			}
			if err := plan.Apply(t.Context(), strings.Repeat("0", 64), func() error { return nil }); err == nil {
				t.Fatal("wrong approval was accepted")
			}
			if !reflect.DeepEqual(before, snapshotCronLockFiles(t, root)) {
				t.Fatal("wrong approval changed recovery evidence")
			}
			if err := plan.Apply(t.Context(), plan.Review().SHA256, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			if err := plan.Apply(t.Context(), plan.Review().SHA256, func() error { return nil }); err == nil {
				t.Fatal("recovery authority was replayed")
			}
			if err := plan.Close(); err != nil {
				t.Fatal(err)
			}
			observed, err := Inspect(options)
			if err != nil || observed.OwnedFeed != test.feed || observed.OwnedHA != test.ha {
				t.Fatal("wrong recovered scheduling", observed, err)
			}
			final := snapshotCronLockFiles(t, root)
			want := 0
			if test.feed || test.ha {
				want = 1
			}
			if len(final) != want {
				t.Fatal("recovery left transaction artifacts", final)
			}
		})
	}
}

func TestReviewedCronRecoveryRefusesDriftAndCancellation(t *testing.T) {
	for _, kind := range []string{"legacy", "provider", "same-bytes-write", "context", "preflight", "closed"} {
		t.Run(kind, func(t *testing.T) {
			reader := &testLegacyReader{}
			options, path := testCronOptions(t, reader)
			runCronSIGKILLHelper(t, options.RootPath, "create", "cron-transaction-mutated:create")
			providerChanged := false
			options.AttestCronDProvider = func() error {
				if providerChanged {
					return errors.New("provider changed")
				}
				return nil
			}
			plan, err := PrepareRecovery(t.Context(), options)
			if err != nil {
				t.Fatal(err)
			}
			defer plan.Close()
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			preflight := func() error { return nil }
			switch kind {
			case "legacy":
				reader.set("# changed root crontab\n", true)
			case "provider":
				providerChanged = true
			case "same-bytes-write":
				content, err := root.ReadFile(transactionFileName)
				if err != nil {
					t.Fatal(err)
				}
				file, err := root.OpenFile(transactionFileName, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = file.Write(content); err != nil {
					t.Fatal(err)
				}
				if err = file.Close(); err != nil {
					t.Fatal(err)
				}
			case "context":
				cancel()
			case "preflight":
				preflight = func() error { return errors.New("unresolved lifecycle") }
			case "closed":
				if err := plan.Close(); err != nil {
					t.Fatal(err)
				}
			}
			before := snapshotCronLockFiles(t, root)
			if err := plan.Apply(ctx, plan.Review().SHA256, preflight); err == nil {
				t.Fatal("changed recovery authority accepted")
			}
			if !reflect.DeepEqual(before, snapshotCronLockFiles(t, root)) {
				t.Fatal("refusal changed evidence")
			}
		})
	}
}

func TestReviewedCronRecoveryRechecksGuardBeforeMutation(t *testing.T) {
	options, path := testCronOptions(t, &testLegacyReader{})
	runCronSIGKILLHelper(t, options.RootPath, "create", "cron-transaction-mutated:create")
	plan, err := PrepareRecovery(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	before := snapshotCronLockFiles(t, root)
	calls := 0
	refused := errors.New("independent lifecycle state changed")
	err = plan.Apply(t.Context(), plan.Review().SHA256, func() error {
		calls++
		if calls > 1 {
			return refused
		}
		return nil
	})
	if !errors.Is(err, refused) || calls < 2 {
		t.Fatal("missing before-mutation guard", calls, err)
	}
	if !reflect.DeepEqual(before, snapshotCronLockFiles(t, root)) {
		t.Fatal("late guard refusal changed evidence")
	}
}
