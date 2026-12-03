//go:build linux

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRemovalPublicationBorrowUsesOriginalFlockAndNeverUnlocksIt(t *testing.T) {
	policy, store, _ := activationApprovalFixture(t)
	before := intentFixtureFiles(t, policy.root)
	publication, err := holdRemovalPublicationAt(t.Context(), policy.root, store.uid)
	if err != nil {
		t.Fatal(err)
	}
	defer publication.Close()
	originalLease := publication.lease
	// A separate open proves the old reacquiring API is excluded by the real lock.
	if direct, err := policy.holdActivationAbsentRetainingFailureAt(t.Context(), store); err == nil || direct != nil {
		t.Fatal("independent absence owner reacquired keeper publication flock", err)
	}
	borrowed, err := publication.borrowActivationAbsentAt(t.Context(), store)
	if err != nil {
		t.Fatal(err)
	}
	if publication.lease != originalLease || borrowed.lease != nil || borrowed.borrowed != publication || borrowed.SHA256() == "" {
		t.Fatal("borrow replaced its original live publication owner")
	}
	if err := borrowed.Revalidate(t.Context()); err != nil {
		t.Fatal(err)
	}
	contender, err := os.Open(policy.root)
	if err != nil {
		t.Fatal(err)
	}
	defer contender.Close()
	excludes := func() {
		t.Helper()
		if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
			t.Fatal("original publication flock was released", err)
		}
	}
	excludes()
	copied := *borrowed
	if copied.Close() == nil || copied.Revalidate(t.Context()) == nil || copied.SHA256() != "" {
		t.Fatal("copied observation acquired original borrow rights")
	}
	excludes()
	if err := borrowed.Close(); err != nil {
		t.Fatal(err)
	}
	excludes()
	if err := publication.Revalidate(t.Context()); err != nil {
		t.Fatal("closing borrowed observation invalidated original held lease", err)
	}
	if borrowed.SHA256() != "" || borrowed.Revalidate(t.Context()) == nil {
		t.Fatal("closed borrowed observation remained usable")
	}
	if _, err := publication.borrowActivationAbsentAt(t.Context(), store); err == nil {
		t.Fatal("closed observation admitted a second generation")
	}
	if !reflect.DeepEqual(before, intentFixtureFiles(t, policy.root)) {
		t.Fatal("borrowing changed policy bytes or metadata")
	}
	if _, err := os.Lstat(store.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("borrow created activation state", err)
	}
	if err := publication.Close(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal("original final close did not release flock", err)
	}
}

func TestRemovalPublicationBorrowRefusesChangedOrExistingAuthorityAndRetainsLock(t *testing.T) {
	for _, kind := range []string{"empty-state", "approved", "malformed-policy", "changed-after-borrow", "changed-policy-after-borrow", "cancel-after-borrow", "copied-publication"} {
		t.Run(kind, func(t *testing.T) {
			policy, store, request := activationApprovalFixture(t)
			if kind == "approved" {
				_ = approveActivationFixture(t, policy, store, request)
			}
			if kind == "empty-state" {
				if err := os.MkdirAll(store.path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "malformed-policy" {
				if err := os.WriteFile(filepath.Join(policy.root, "modules", "00-core.toml"), []byte("[incomplete\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			publication, err := holdRemovalPublicationAt(t.Context(), policy.root, store.uid)
			if err != nil {
				t.Fatal(err)
			}
			defer publication.Close()
			contender, err := os.Open(policy.root)
			if err != nil {
				t.Fatal(err)
			}
			defer contender.Close()
			if kind == "copied-publication" {
				copied := *publication
				if borrowed, err := copied.borrowActivationAbsentAt(t.Context(), store); borrowed != nil || err == nil {
					t.Fatal("copied publication issued a borrow", err)
				}
			} else {
				borrowed, captureErr := publication.borrowActivationAbsentAt(t.Context(), store)
				switch kind {
				case "changed-after-borrow":
					if captureErr != nil {
						t.Fatal(captureErr)
					}
					if err := os.MkdirAll(store.path, 0700); err != nil {
						t.Fatal(err)
					}
					if borrowed.Revalidate(t.Context()) == nil {
						t.Fatal("new activation state preserved absence claim")
					}
				case "changed-policy-after-borrow":
					if captureErr != nil {
						t.Fatal(captureErr)
					}
					if err := os.WriteFile(filepath.Join(policy.root, "modules", "00-core.toml"), []byte("[incomplete\n"), 0600); err != nil {
						t.Fatal(err)
					}
					if borrowed.Revalidate(t.Context()) == nil {
						t.Fatal("changed policy preserved original borrowed observation")
					}
				case "cancel-after-borrow":
					if captureErr != nil {
						t.Fatal(captureErr)
					}
					ctx, cancel := context.WithCancel(t.Context())
					cancel()
					if borrowed.Revalidate(ctx) == nil || borrowed.Revalidate(t.Context()) == nil {
						t.Fatal("failed borrow silently regained authority")
					}
				default:
					if captureErr == nil || borrowed == nil || borrowed.SHA256() != "" {
						t.Fatal("unresolved activation state became absence", captureErr)
					}
				}
				if borrowed != nil {
					if err := borrowed.Close(); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := publication.borrowActivationAbsentAt(t.Context(), store); err == nil {
					t.Fatal("failed capture was retried as fresh absence")
				}
			}
			if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
				t.Fatal("borrow refusal or close released original lease", err)
			}
		})
	}
}

func TestRemovalPublicationOwnerCloseClosesOutstandingBorrow(t *testing.T) {
	policy, store, _ := activationApprovalFixture(t)
	publication, err := holdRemovalPublicationAt(t.Context(), policy.root, store.uid)
	if err != nil {
		t.Fatal(err)
	}
	borrowed, err := publication.borrowActivationAbsentAt(t.Context(), store)
	if err != nil {
		t.Fatal(err)
	}
	anchor := borrowed.observation.anchor
	if err := publication.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := anchor.Stat("."); err == nil {
		t.Fatal("final original owner left borrowed observation descriptor open")
	}
	if borrowed.SHA256() != "" || borrowed.Revalidate(t.Context()) == nil {
		t.Fatal("borrow outlived its actual publication owner")
	}
	if err := borrowed.Close(); err != nil {
		t.Fatal("borrowed final close was not idempotent", err)
	}
}
