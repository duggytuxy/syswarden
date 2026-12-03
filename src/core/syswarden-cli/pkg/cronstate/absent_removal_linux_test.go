//go:build linux

package cronstate

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRetiredCronWriterAbsenceRequiresEmptyStateAndPositiveWitness(t *testing.T) {
	for _, kind := range []string{"empty", "missing-witness", "refused-witness", "changed-witness", "owned", "pending", "transaction", "legacy", "lock-present", "lock-reappears"} {
		t.Run(kind, func(t *testing.T) {
			reader := &testLegacyReader{content: "# administrator job\n11 4 * * * /usr/local/sbin/operator-job\n", present: true}
			options, path := testCronOptions(t, reader)
			options.AttestCronDProvider = func() error {
				t.Fatal("verifying erased scheduling state queried a live cron provider")
				return errors.New("shared cron service is stopped")
			}
			lockPath := filepath.Join(options.RootPath, WriterLockRelativePath)
			if kind != "lock-present" {
				if err := os.Remove(lockPath); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			options.RevalidateLifecycle = func() error {
				calls++
				if kind == "refused-witness" || kind == "changed-witness" && calls > 1 {
					return errors.New("removal custody no longer valid")
				}
				if kind == "lock-reappears" && calls > 1 {
					return os.WriteFile(lockPath, []byte(WriterLockContent), 0600)
				}
				return nil
			}
			switch kind {
			case "missing-witness":
				options.RevalidateLifecycle = nil
			case "legacy":
				reader.set(legacyFeed(17), true)
			case "owned", "pending", "transaction":
				name := map[string]string{"owned": options.FileName, "pending": pendingFileName, "transaction": transactionFileName}[kind]
				if err := os.WriteFile(filepath.Join(path, name), []byte("retained ambiguous evidence\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			before := snapshotCronLockFiles(t, root)
			err = VerifyAbsentForRemoval(options)
			if (err == nil) != (kind == "empty") {
				t.Fatal("wrong removal absence decision", kind, err)
			}
			if !reflect.DeepEqual(before, snapshotCronLockFiles(t, root)) {
				t.Fatal("absence verification modified retained state")
			}
			if kind == "empty" && calls != 2 {
				t.Fatal("positive removal witness not checked twice", calls)
			}
		})
	}
}

func TestRetainedWriterRemovalProofKeepsLeaseAndRejectsAmbiguity(t *testing.T) {
	for _, kind := range []string{"empty", "missing-witness", "refused-witness", "late-owned", "late-witness-owned", "legacy", "owned", "pending", "closed", "different-root", "different-owner", "changed-lock"} {
		t.Run(kind, func(t *testing.T) {
			reader := &testLegacyReader{content: "# independent administrator schedule\n11 4 * * * /usr/local/sbin/operator-job\n", present: true}
			options, path := testCronOptions(t, reader)
			lease, err := AcquireWriterLease(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			calls := 0
			options.RevalidateLifecycle = func() error {
				calls++
				if kind == "refused-witness" {
					return errors.New("removal witness revoked")
				}
				if kind == "late-witness-owned" && calls == 2 {
					return os.WriteFile(filepath.Join(path, options.FileName), []byte("schedule appeared during final witness\n"), 0600)
				}
				return nil
			}
			switch kind {
			case "missing-witness":
				options.RevalidateLifecycle = nil
			case "legacy":
				reader.set(legacyFeed(17), true)
			case "owned", "pending":
				name := options.FileName
				if kind == "pending" {
					name = pendingFileName
				}
				if err := os.WriteFile(filepath.Join(path, name), []byte("retained scheduling evidence\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "closed":
				if err := lease.Close(); err != nil {
					t.Fatal(err)
				}
			case "different-root":
				options.RootPath = t.TempDir()
			case "different-owner":
				options.FileOwnerUID++
			case "changed-lock":
				if err := os.WriteFile(filepath.Join(options.RootPath, WriterLockRelativePath), []byte("changed retained asset\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "late-owned":
				reads := 0
				original := options.ReadRootCrontab
				options.ReadRootCrontab = func() (string, bool, error) {
					reads++
					if reads == 1 {
						if err := os.WriteFile(filepath.Join(path, options.FileName), []byte("appeared after witness\n"), 0600); err != nil {
							t.Fatal(err)
						}
					}
					return original()
				}
			}
			err = lease.VerifyEmptyForRemoval(options)
			if (err == nil) != (kind == "empty") {
				t.Fatal("wrong retained lease decision", kind, err)
			}
			if kind == "empty" {
				if calls != 2 {
					t.Fatal("lifecycle was not checked at both boundaries", calls)
				}
				if err := lease.Validate(); err != nil {
					t.Fatal("verification lost the exact lease", err)
				}
				competing, err := AcquireWriterLease(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
				if competing != nil {
					if cleanupErr := competing.Close(); cleanupErr != nil {
						t.Error("private fixture cleanup:", cleanupErr)
					}
					t.Fatal("empty-store verification released writer exclusion")
				}
				if err == nil {
					t.Fatal("contending writer was not refused")
				}
				if err := VerifyAbsentForRemoval(options); err == nil {
					t.Fatal("held lock was mistaken for positive absence")
				}
			}
		})
	}
	var absent *WriterLease
	options, _ := testCronOptions(t, &testLegacyReader{})
	if err := absent.VerifyEmptyForRemoval(options); err == nil {
		t.Fatal("nil lease granted removal authority")
	}
}
