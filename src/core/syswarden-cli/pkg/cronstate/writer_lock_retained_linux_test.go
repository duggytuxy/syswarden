//go:build linux

package cronstate

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestRetainedCronWriterUsesOriginalKernelLockAcrossFailure(t *testing.T) {
	options, _ := testCronOptions(t, &testLegacyReader{})
	owner, err := AcquireWriterLeaseRetainingFailure(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	path := filepath.Join(options.RootPath, WriterLockRelativePath)
	original, err := os.OpenInRoot(options.RootPath, WriterLockRelativePath)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	if err := syscall.Flock(int(original.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal("independent writer acquired held inode", err)
	}
	if err := os.Rename(path, path+".retained"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(WriterLockContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := owner.Validate(); err == nil {
		t.Fatal("replacement lock accepted")
	}
	if err := syscall.Flock(int(original.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal("validation failure released original lock", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(original.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal("closed writer did not release original inode", err)
	}
}

func TestRetainedCronWriterPreAcquisitionFailureReturnsNoOwner(t *testing.T) {
	options, _ := testCronOptions(t, &testLegacyReader{})
	path := filepath.Join(options.RootPath, WriterLockRelativePath)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	owner, err := AcquireWriterLeaseRetainingFailure(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
	if owner != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing writer lock created retained authority", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("acquisition created a scheduling lock", err)
	}
}
