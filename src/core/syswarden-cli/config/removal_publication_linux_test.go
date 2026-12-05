//go:build linux

package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRemovalPublicationExcludesRealPublisherWithoutParsingPolicy(t *testing.T) {
	policy, store, _ := activationApprovalFixture(t)
	path := filepath.Join(policy.root, "administrator-malformed.toml")
	if err := os.WriteFile(path, []byte("[deliberately incomplete administrator input\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before := intentFixtureFiles(t, policy.root)
	held, err := holdRemovalPublicationAt(t.Context(), policy.root, store.uid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Close() })
	if other, err := holdRemovalPublicationAt(t.Context(), policy.root, store.uid); err == nil || other != nil {
		t.Fatal("second removal acquired original publication flock", err)
	}
	// Use the actual configuration publisher lock, independent of policy parsing.
	original, err := os.Stat(policy.root)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := holdConfigurationPublication(policy.root, original); err == nil || other != nil {
		t.Fatal("configuration publisher acquired removal-held directory", err)
	}
	directory, err := os.Open(policy.root)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if err := unix.Flock(int(directory.Fd()), unix.LOCK_SH|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("shared reader acquired publication custody", err)
	}
	if err := held.Revalidate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, intentFixtureFiles(t, policy.root)) {
		t.Fatal("read-only custody changed administrator configuration")
	}
	if _, err := os.Lstat(store.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("custody created activation authority", err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(directory.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal("closed custody retained its flock", err)
	}
}

func TestRemovalPublicationReplacementRetainsOriginalLockUntilExplicitClose(t *testing.T) {
	policy, store, _ := activationApprovalFixture(t)
	held, err := holdRemovalPublicationAt(t.Context(), policy.root, store.uid)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	old := policy.root + "-original"
	if err := os.Rename(policy.root, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(policy.root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := held.Revalidate(t.Context()); err == nil {
		t.Fatal("replaced path validated as original publication inode")
	}
	copied := *held
	if err := copied.Close(); err == nil {
		t.Fatal("copied custody closed original lock")
	}
	file, err := configFixtureRoot(t, filepath.Dir(policy.root)).Open(filepath.Base(policy.root) + "-original")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("failed revalidation released original custody", err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := held.Revalidate(t.Context()); err == nil {
		t.Fatal("closed publication owner revalidated")
	}
}

func TestRemovalPublicationMissingDirectoryCreatesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent")
	held, err := holdRemovalPublicationAt(t.Context(), path, activationFixtureOwnerUID(t))
	if held != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatal("absent directory was acquired", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing directory was created", err)
	}
}
