//go:build linux

package cronstate

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

func TestActivationPreflightBorrowsExactLiveWriterWithoutReleasingIt(t *testing.T) {
	options, directory := testCronOptions(t, &testLegacyReader{content: "# independent administrator\n", present: true})
	ordinary, digest, err := PreflightForActivation(options, false)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := AcquireWriterLease(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	before := snapshotCronLockFiles(t, root)
	if _, _, err := PreflightForActivation(options, false); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal("independent acquisition did not reproduce owner self-contention", err)
	}
	observed, actual, err := lease.PreflightForActivation(options, false)
	if err != nil || actual != digest || observed != ordinary {
		t.Fatal("held observation changed evidence", err)
	}
	if next, err := AcquireWriterLease(options.RootPath, options.FileOwnerUID, options.FileOwnerGID); next != nil || !errors.Is(err, syscall.EWOULDBLOCK) {
		if next != nil {
			if cleanupErr := next.Close(); cleanupErr != nil {
				t.Error("private fixture cleanup:", cleanupErr)
			}
		}
		t.Fatal("borrowed observation released serialization", err)
	}
	if !reflect.DeepEqual(before, snapshotCronLockFiles(t, root)) {
		t.Fatal("borrowed inspection changed scheduling")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := AcquireWriterLease(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
	if err != nil {
		t.Fatal("owner close did not release its own serialization", err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestActivationPreflightHeldWriterRefusesForeignClosedChangedAndPending(t *testing.T) {
	for _, kind := range []string{"nil", "foreign-root", "foreign-owner", "closed", "replacement", "same-byte-write", "pending", "late-close", "late-replacement"} {
		t.Run(kind, func(t *testing.T) {
			options, directory := testCronOptions(t, &testLegacyReader{})
			lease, err := AcquireWriterLease(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			supplied := lease
			path := filepath.Join(options.RootPath, WriterLockRelativePath)
			replace := func() error {
				if err := os.Rename(path, path+".old"); err != nil {
					return err
				}
				return os.WriteFile(path, []byte(WriterLockContent), 0600)
			}
			switch kind {
			case "nil":
				supplied = nil
			case "foreign-root":
				other, _ := testCronOptions(t, &testLegacyReader{})
				options.RootPath = other.RootPath
			case "foreign-owner":
				options.FileOwnerUID++
			case "closed":
				err = lease.Close()
			case "replacement":
				err = replace()
			case "same-byte-write":
				err = os.WriteFile(path, []byte(WriterLockContent), 0600)
			case "pending":
				err = os.WriteFile(filepath.Join(directory, pendingFileName), []byte("unresolved\n"), 0600)
			case "late-close", "late-replacement":
				options.AttestCronDProvider = func() error {
					if kind == "late-close" {
						return lease.Close()
					}
					return replace()
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, digest, err := supplied.PreflightForActivation(options, false); err == nil || digest != "" {
				t.Fatal("borrowed observation accepted invalid custody or pending scheduling", err)
			}
		})
	}
}
