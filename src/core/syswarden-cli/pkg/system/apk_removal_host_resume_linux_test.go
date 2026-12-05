//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The first observer retains four distinct kernel pidfds. A subsequent process
// receives no handles or fabricated lease; it uses the protected prospective
// receipt and fresh native flock. Signed originals and consumers are still
// component fixtures, not production role-constructor or family-exclusion proof.
func TestAPKHostRestorationDurableObserverResumesAfterProcessLoss(t *testing.T) {
	if os.Getenv("SYSWARDEN_DURABLE_HOST_CHILD") == "private-fixture-v1" {
		host, digest := os.Getenv("SYSWARDEN_DURABLE_HOST_ROOT"), os.Getenv("SYSWARDEN_DURABLE_HOST_DIGEST")
		key, err := base64.StdEncoding.Strict().DecodeString(os.Getenv("SYSWARDEN_DURABLE_HOST_KEY"))
		if err != nil || len(key) != ed25519.PublicKeySize {
			t.Fatal("invalid private key fixture")
		}
		s, err := resumeAPKRemovalHostRestoration(t.Context(), host, digest, map[string]ed25519.PublicKey{testReleaseKeyID: key}, func(context.Context) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		review, err := s.Review(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Apply(t.Context(), apkTransitionDigest(review)); err != nil {
			t.Fatal(err)
		}
		if len(s.restorer.applied) != len(s.restorer.operations()) {
			t.Fatal("incomplete resumed restoration")
		}
		return
	}
	for _, kind := range []string{"before-publication", "regular-file", "directory", "configuration-link"} {
		t.Run(kind, func(t *testing.T) {
			f, b := apkHostRecoveryBridgeFixture(t, false, func(host string) {
				if kind == "directory" {
					if err := os.MkdirAll(filepath.Join(host, "etc/syswarden/nested/deep"), 0750); err != nil {
						t.Fatal(err)
					}
					if err := writeSystemTestFileAt(host, "etc/syswarden/nested/deep/policy.toml", []byte("# original nested choice\n"), 0640); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "configuration-link" {
					if err := os.Symlink("99-user.toml", filepath.Join(host, "etc/syswarden/policy-link")); err != nil {
						t.Fatal(err)
					}
				}
			})
			if kind == "directory" {
				if err := os.RemoveAll(filepath.Join(f.host, "etc/syswarden/nested")); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "configuration-link" {
				if err := os.Remove(filepath.Join(f.host, "etc/syswarden/policy-link")); err != nil {
					t.Fatal(err)
				}
			}
			s, err := b.BeginHostRestoration(t.Context(), f.original.keys, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			review, err := s.Review(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			raw, err := readSystemTestFileAt(f.journal.path, apkRemovalReapedLeaf)
			if err != nil {
				t.Fatal(err)
			}
			var receipt apkRemovalOriginalRolesReceipt
			if err = decodeAPKTransitionJSON(raw, &receipt); err != nil || !receipt.RecoveryRequired || receipt.ContinuousExclusion || receipt.Observation.OriginalHandlesReaped != 4 {
				t.Fatal("invalid prospective receipt", err)
			}
			if kind != "before-publication" {
				count := 0
				s.restorer.publish = func(a int, b string, c int, d string, flags uint) error {
					if err := unix.Renameat2(a, b, c, d, flags); err != nil {
						return err
					}
					count++
					if kind != "configuration-link" || count == len(s.restorer.operations()) {
						return errors.New("injected observer loss after atomic publication")
					}
					return nil
				}
				if err = s.Apply(t.Context(), apkTransitionDigest(review)); err == nil {
					t.Fatal("injected interruption accepted")
				}
			}
			digest, journalPath := f.journal.digest, f.journal.path
			if err = errors.Join(b.Close(), f.original.file.Close()); err != nil {
				t.Fatal(err)
			}
			if err = os.Remove(f.original.path); err != nil {
				t.Fatal(err)
			}
			if err = os.RemoveAll(filepath.Join(f.host, "opt/syswarden")); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestAPKHostRestorationDurableObserverResumesAfterProcessLoss$", "-test.timeout=20s")
			cmd.Env = append(os.Environ(), "SYSWARDEN_DURABLE_HOST_CHILD=private-fixture-v1", "SYSWARDEN_DURABLE_HOST_ROOT="+f.host, "SYSWARDEN_DURABLE_HOST_DIGEST="+digest, "SYSWARDEN_DURABLE_HOST_KEY="+base64.StdEncoding.EncodeToString(f.original.keys[testReleaseKeyID]))
			cmd.WaitDelay = time.Second
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("resumed observer failed: %v: %s", err, out)
			}
			f.journal, err = reopenAPKRemovalKeeperJournal(t.Context(), journalPath, digest)
			if err != nil {
				t.Fatal(err)
			}
			f.assertOriginalFiles(t)
			after, err := readSystemTestFileAt(f.journal.path, apkRemovalReapedLeaf)
			if err != nil || !bytes.Equal(raw, after) {
				t.Fatal("original-role receipt changed", err)
			}
			if kind == "directory" {
				data, err := os.ReadFile(filepath.Join(f.host, "etc/syswarden/nested/deep/policy.toml"))
				if err != nil || string(data) != "# original nested choice\n" {
					t.Fatal("nested choice lost", err)
				}
			}
			if kind == "configuration-link" {
				target, err := os.Readlink(filepath.Join(f.host, "etc/syswarden/policy-link"))
				if err != nil || target != "99-user.toml" {
					t.Fatal("configuration link lost", err)
				}
			}
			// Release the independent file-verification observer before public inspection.
			if err = f.journal.Close(); err != nil {
				t.Fatal(err)
			}
			inspect, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), f.host, digest, f.original.keys)
			if err != nil || !inspect.OriginalRolesReapingRecorded || inspect.KeeperLossObserved || !inspect.RecoveryRequired || inspect.MutationAuthorized {
				t.Fatal("resumed observer invented terminal completion", inspect, err)
			}
		})
	}
}

func TestAPKHostRestorationDurableObserverRefusesUnprovenEntry(t *testing.T) {
	for _, kind := range []string{"missing-receipt", "malformed", "wrong-schema", "symlink", "hard-link", "oversized", "unchanged-host-observation", "wrong-original", "wrong-plan", "wrong-boot", "wrong-world", "wrong-database", "incomplete-roles", "closed-debt", "continuous-exclusion", "writable", "extra-leaf", "pending", "untrusted-key", "missing-guard", "guard", "hook", "world", "database", "native-lock", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			f, b := apkHostRecoveryBridgeFixture(t, false)
			s, err := b.BeginHostRestoration(t.Context(), f.original.keys, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(f.journal.path, apkRemovalReapedLeaf)
			raw, err := readSystemTestFileAt(f.journal.path, apkRemovalReapedLeaf)
			if err != nil {
				t.Fatal(err)
			}
			var receipt apkRemovalOriginalRolesReceipt
			if err = decodeAPKTransitionJSON(raw, &receipt); err != nil {
				t.Fatal(err)
			}
			digest := f.journal.digest
			if err = b.Close(); err != nil {
				t.Fatal(err)
			}
			_ = s
			guard := func(context.Context) error { return nil }
			keys := f.original.keys
			ctx := t.Context()
			switch kind {
			case "missing-receipt":
				err = os.Remove(path)
			case "malformed":
				raw = []byte("{}\n")
			case "wrong-schema":
				receipt.Schema = "syswarden-apk-recovery-original-roles/v2"
			case "symlink":
				elsewhere := filepath.Join(filepath.Dir(f.journal.path), "foreign-receipt")
				if err = os.Rename(path, elsewhere); err == nil {
					err = os.Symlink(elsewhere, path)
				}
			case "hard-link":
				err = os.Link(path, filepath.Join(filepath.Dir(f.journal.path), "foreign-hardlink"))
			case "oversized":
				if err = os.Chmod(path, 0600); err == nil {
					err = os.WriteFile(path, bytes.Repeat([]byte("x"), 4097), 0600)
				}
				if err == nil {
					err = os.Chmod(path, 0400)
				}
			case "unchanged-host-observation":
				old, e := apkExecutionJSON(apkRemovalKeeperJournalObservation{Schema: "syswarden-apk-removal-keeper-observation/v1", OriginalSHA256: digest, RecoveryRequired: true, Observation: receipt.Observation})
				if e != nil {
					t.Fatal(e)
				}
				name := filepath.Join(f.journal.path, "keeper-loss-observed.json")
				err = os.WriteFile(name, old, 0400)
			case "wrong-original":
				receipt.OriginalSHA256 = strings.Repeat("0", 64)
			case "wrong-plan":
				receipt.Observation.PlanSHA256 = strings.Repeat("0", 64)
			case "wrong-boot":
				receipt.Observation.BootID = "00000000-0000-0000-0000-000000000000"
			case "wrong-world":
				receipt.Observation.WorldSHA256 = strings.Repeat("0", 64)
			case "wrong-database":
				receipt.Observation.DatabaseSHA256 = strings.Repeat("0", 64)
			case "incomplete-roles":
				receipt.Observation.OriginalHandlesReaped = 3
			case "closed-debt":
				receipt.RecoveryRequired = false
			case "continuous-exclusion":
				receipt.ContinuousExclusion = true
			case "writable":
				err = os.Chmod(path, 0600)
			case "extra-leaf":
				err = os.WriteFile(filepath.Join(f.journal.path, "unexpected"), []byte("foreign\n"), 0400)
			case "pending":
				err = writeSystemTestFileAt(f.journal.path, "."+apkRemovalReapedLeaf+".pending", raw, 0600)
			case "untrusted-key":
				keys = nil
			case "missing-guard":
				guard = nil
			case "guard":
				guard = func(context.Context) error { return errors.New("independent consumers not excluded") }
			case "hook":
				err = writeSystemTestFileAt(f.host, filepath.Join(apkTransitionGateDirectory, "administrator-hook"), []byte("#!/bin/sh\nexit 1\n"), 0755)
			case "world":
				err = os.WriteFile(filepath.Join(f.host, "etc/apk/world"), []byte("changed\n"), 0600)
			case "database":
				err = os.WriteFile(filepath.Join(f.host, "lib/apk/db/installed"), []byte("changed\n"), 0600)
			case "native-lock":
				lock, e := openAPKDatabaseLock(t.Context(), f.host, &f.journal.record.Plan.Lock, true)
				if e != nil {
					t.Fatal(e)
				}
				defer lock.Close()
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind == "malformed" || strings.HasPrefix(kind, "wrong-") || kind == "incomplete-roles" || kind == "closed-debt" || kind == "continuous-exclusion" {
				if kind != "malformed" {
					raw, err = apkExecutionJSON(receipt)
					if err != nil {
						t.Fatal(err)
					}
				}
				if err = os.Chmod(path, 0600); err != nil {
					t.Fatal(err)
				}
				if err = writeSystemTestFileAt(f.journal.path, apkRemovalReapedLeaf, raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err = os.Chmod(path, 0400); err != nil {
					t.Fatal(err)
				}
			}
			resumed, e := resumeAPKRemovalHostRestoration(ctx, f.host, digest, keys, guard)
			if resumed != nil {
				_ = resumed.Close()
			}
			if e == nil {
				t.Fatal("unproven resumed observer admitted")
			}
			for _, name := range apkHostRestoreFixturePaths {
				if _, e := os.Lstat(filepath.Join(f.host, name)); !os.IsNotExist(e) {
					t.Fatal("refused observer wrote host state", name, e)
				}
			}
			if _, e := os.Lstat(filepath.Join(filepath.Dir(f.journal.path), digest+"-host-restoration")); !os.IsNotExist(e) {
				t.Fatal("refused observer created attempt", e)
			}
		})
	}
}

func TestAPKHostRestorationDurableObserverLosesCustody(t *testing.T) {
	for _, kind := range []string{"receipt-replacement", "unlock", "downgrade", "guard", "administrator-file", "hook", "approval"} {
		t.Run(kind, func(t *testing.T) {
			f, b := apkHostRecoveryBridgeFixture(t, false)
			if _, err := b.BeginHostRestoration(t.Context(), f.original.keys, func(context.Context) error { return nil }); err != nil {
				t.Fatal(err)
			}
			digest := f.journal.digest
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			allow := true
			s, err := resumeAPKRemovalHostRestoration(t.Context(), f.host, digest, f.original.keys, func(context.Context) error {
				if !allow {
					return errors.New("consumer custody lost")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			review, err := s.Review(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			approval := apkTransitionDigest(review)
			switch kind {
			case "receipt-replacement":
				path := filepath.Join(s.journal.path, apkRemovalReapedLeaf)
				raw, e := readSystemTestFileAt(s.journal.path, apkRemovalReapedLeaf)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.Rename(path, path+".retired"); e != nil {
					t.Fatal(e)
				}
				if e = writeSystemTestFileAt(s.journal.path, apkRemovalReapedLeaf, raw, 0400); e != nil {
					t.Fatal(e)
				}
				if e = os.Remove(path + ".retired"); e != nil {
					t.Fatal(e)
				}
			case "unlock":
				err = unix.Flock(int(s.lease.lock.file.Fd()), unix.LOCK_UN)
			case "downgrade":
				err = unix.Flock(int(s.lease.lock.file.Fd()), unix.LOCK_SH)
			case "guard":
				allow = false
			case "administrator-file":
				err = writeSystemTestFileAt(f.host, "etc/syswarden/keep.toml", []byte("administrator changed retained configuration\n"), 0600)
			case "hook":
				err = writeSystemTestFileAt(f.host, filepath.Join(apkTransitionGateDirectory, "administrator-hook"), []byte("#!/bin/sh\nexit 1\n"), 0755)
			case "approval":
				approval = strings.Repeat("0", 64)
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind != "approval" {
				if _, err = s.Review(t.Context()); err == nil {
					t.Fatal("stale review accepted")
				}
			}
			if err = s.Apply(t.Context(), approval); err == nil {
				t.Fatal("lost recovery custody accepted")
			}
			if !s.closed || s.lease.lock != nil {
				t.Fatal("failed resumed session leaked lease")
			}
			for _, name := range apkHostRestoreFixturePaths {
				if _, e := os.Lstat(filepath.Join(f.host, name)); !os.IsNotExist(e) {
					t.Fatal("failed resumed session published state", name, e)
				}
			}
		})
	}
}

func TestAPKHostRestorationBridgeReviewRejectsAdministratorChange(t *testing.T) {
	f, b := apkHostRecoveryBridgeFixture(t, false)
	s, err := b.BeginHostRestoration(t.Context(), f.original.keys, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = writeSystemTestFileAt(f.host, "etc/syswarden/keep.toml", []byte("administrator changed original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Review(t.Context()); err == nil {
		t.Fatal("cached review concealed changed administrator state")
	}
	for _, name := range apkHostRestoreFixturePaths {
		if _, e := os.Lstat(filepath.Join(f.host, name)); !os.IsNotExist(e) {
			t.Fatal("review published host state", name, e)
		}
	}
}

func TestAPKHostRestorationDurableObserverStopsPartialPublication(t *testing.T) {
	for _, kind := range []string{"guard", "unlock"} {
		t.Run(kind, func(t *testing.T) {
			f, b := apkHostRecoveryBridgeFixture(t, false)
			if _, err := b.BeginHostRestoration(t.Context(), f.original.keys, func(context.Context) error { return nil }); err != nil {
				t.Fatal(err)
			}
			digest, path := f.journal.digest, f.journal.path
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			allow := true
			s, err := resumeAPKRemovalHostRestoration(t.Context(), f.host, digest, f.original.keys, func(context.Context) error {
				if !allow {
					return errors.New("independent consumer custody lost")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			review, err := s.Review(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			s.restorer.publish = func(a int, b string, c int, d string, flags uint) error {
				calls++
				if calls != 1 {
					t.Fatal("publication continued after custody loss")
				}
				if err := unix.Renameat2(a, b, c, d, flags); err != nil {
					return err
				}
				if kind == "guard" {
					allow = false
					return nil
				}
				return unix.Flock(int(s.lease.lock.file.Fd()), unix.LOCK_UN)
			}
			if err = s.Apply(t.Context(), apkTransitionDigest(review)); err == nil || !s.closed || s.lease.lock != nil {
				t.Fatal("partial observer failure did not revoke session", err)
			}
			for i, name := range apkHostRestoreFixturePaths {
				raw, e := readSystemTestFileAt(f.host, name)
				if i == 0 {
					if e != nil || !bytes.Equal(raw, f.files[name]) {
						t.Fatal("first original was not preserved", e)
					}
				} else if !os.IsNotExist(e) {
					t.Fatal("later original was published", name, e)
				}
			}
			next, err := resumeAPKRemovalHostRestoration(t.Context(), f.host, digest, f.original.keys, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			nextReview, err := next.Review(t.Context())
			if err != nil || !bytes.Equal(review, nextReview) {
				t.Fatal("durable review changed on retry", err)
			}
			if err = next.Apply(t.Context(), apkTransitionDigest(nextReview)); err != nil {
				t.Fatal(err)
			}
			if err = next.Close(); err != nil {
				t.Fatal(err)
			}
			f.journal, err = reopenAPKRemovalKeeperJournal(t.Context(), path, digest)
			if err != nil {
				t.Fatal(err)
			}
			f.assertOriginalFiles(t)
		})
	}
}
