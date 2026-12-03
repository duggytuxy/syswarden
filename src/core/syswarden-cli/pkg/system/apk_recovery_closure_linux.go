//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

type apkRecoveryClosureIO struct {
	write         func(*os.File, []byte) (int, error)
	syncFile      func(*os.File) error
	closeFile     func(*os.File) error
	syncDirectory func(*pinnedServiceDirectory) error
	link          func(int, string, int, string, int) error
	unlink        func(int, string, int) error
}

func apkRecoveryClosureDefaultIO() apkRecoveryClosureIO {
	return apkRecoveryClosureIO{(*os.File).Write, (*os.File).Sync, (*os.File).Close, (*pinnedServiceDirectory).sync, unix.Linkat, unix.Unlinkat}
}

// The pending proof reaches stable storage while every effect-bearing lease is
// still held. Only successful resource closure permits its positive final name.
// Failures preserve exclusive pending evidence and cannot be retried implicitly.
func completeAPKRecoveryClosure(ctx context.Context, journal *apkRecoveryJournal, name string, raw []byte, check, closeResources func() error) error {
	return completeAPKRecoveryClosureUsing(ctx, journal, name, raw, check, closeResources, apkRecoveryClosureDefaultIO())
}
func completeAPKRecoveryClosureUsing(ctx context.Context, journal *apkRecoveryJournal, name string, raw []byte, check, closeResources func() error, ops apkRecoveryClosureIO) (result error) {
	if ctx == nil || journal == nil || check == nil || closeResources == nil || len(raw) == 0 || name != "pre-exclusion-closed.json" && name != "source-restoration-closed.json" && name != "configuration-staged.json" {
		return errors.New("APK recovery closure requires exact custody and a supported phase")
	}
	directory := journal.directory
	pending := name + ".pending"
	for _, entry := range []string{name, pending, name + ".unresolved"} {
		if _, err := directory.root.Lstat(entry); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("APK recovery closure preserves existing positive or pending evidence"), err)
		}
	}
	if err := errors.Join(ctx.Err(), journal.Revalidate(ctx), check(), journal.RevalidateNames(ctx)); err != nil {
		return err
	}
	file, err := directory.root.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	n, writeErr := ops.write(file, raw)
	if writeErr == nil && n != len(raw) {
		writeErr = io.ErrShortWrite
	}
	syncErr := ops.syncFile(file)
	closeErr := ops.closeFile(file)
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := ops.syncDirectory(directory); err != nil {
		return err
	}
	if err := journal.Admit(ctx, pending, raw); err != nil {
		return err
	}
	// The complete original evidence sweep is repeated after pending publication
	// and immediately before any lease can be released.
	if err := errors.Join(journal.Revalidate(ctx), check(), journal.RevalidateNames(ctx)); err != nil {
		return err
	}
	pendingIdentity := journal.leaves[pending].identity
	if err := closeResources(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := attestRetainedDirectoryParent(directory.file.Name(), directory, false); err != nil {
		return err
	}
	retained, err := readAPKTransitionBytes(directory, pending, int64(len(raw)))
	if err != nil || !bytes.Equal(retained, raw) {
		return errors.Join(errors.New("APK recovery pending closure changed"), err)
	}
	namedPending, err := directory.root.Lstat(pending)
	if err != nil {
		return err
	}
	currentPending, err := apkLauncherIdentity(namedPending)
	if err != nil || currentPending != pendingIdentity {
		return errors.Join(errors.New("APK recovery pending identity changed after resource closure"), err)
	}
	if err := ops.link(directory.fd, pending, directory.fd, name, 0); err != nil {
		return err
	}
	// A failure here retains both names and a two-link file, which every reader
	// rejects. The final name is durable before pending debt can be removed.
	if err := ops.syncDirectory(directory); err != nil {
		return err
	}
	first, e1 := directory.root.Lstat(pending)
	second, e2 := directory.root.Lstat(name)
	if e1 != nil || e2 != nil || !os.SameFile(first, second) || first.Sys().(*syscall.Stat_t).Nlink != 2 || first.Sys().(*syscall.Stat_t).Dev != pendingIdentity.Device || first.Sys().(*syscall.Stat_t).Ino != pendingIdentity.Inode {
		return errors.Join(errors.New("APK recovery closure link identity changed"), e1, e2)
	}
	if err := ops.unlink(directory.fd, pending, 0); err != nil {
		return err
	}
	// Successful pending unlink is the last mutation and the acceptance point.
	// The final file and its name were already synced while pending still existed.
	// Do not add a fallible durability requirement after this point. Persistence
	// of this garbage collection is not claimed: a crash may restore the durable
	// pending name, and independent readers conservatively refuse that debt.

	return nil
}

// The final journal handles are read-only observers. Their cleanup diagnostics
// remain visible, but cannot revoke an already committed durable recovery.
func closeAPKRecoveryObserver(directory *pinnedServiceDirectory, committed bool) error {
	err := closeAPKExecutionDirectory(directory)
	if committed && err != nil {
		return fmt.Errorf("APK recovery completed; final read-only journal cleanup failed: %w", err)
	}
	return err
}
