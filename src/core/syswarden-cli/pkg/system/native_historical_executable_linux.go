//go:build linux

package system

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

const nativeHistoricalExecutionFence = "linux-local-executable-write-exclusion-and-mode-fence-v1"

type nativeHistoricalExecutableIntent struct {
	Schema     string                      `json:"schema"`
	Contract   string                      `json:"contract"`
	Path       string                      `json:"path"`
	Original   nativeActivationRuntimeFile `json:"original"`
	FencedMode uint32                      `json:"fenced_mode"`
}

type nativeHistoricalExecutable struct {
	root     *os.Root
	file     *os.File
	path     string
	original nativeActivationRuntimeFile
	fenced   nativeActivationRuntimeFile
}

func historicalNativeFilesystem(kind int64) bool {
	// Overlay copy-up can change the authenticated inode while opening O_RDWR.
	// Remote filesystems and unqualified lease implementations remain excluded.
	return kind == unix.EXT4_SUPER_MAGIC || kind == unix.XFS_SUPER_MAGIC || kind == unix.BTRFS_SUPER_MAGIC || kind == unix.TMPFS_MAGIC
}

func historicalNativeFile(file *os.File) (nativeActivationRuntimeFile, error) {
	var empty nativeActivationRuntimeFile
	before, err := file.Stat()
	if err != nil {
		return empty, err
	}
	status, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > maximumAPKExecutionHelperBytes {
		return empty, errors.New("historical executable metadata is unavailable")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(file, 0, before.Size()+1))
	if err != nil || n != before.Size() {
		return empty, errors.Join(errors.New("historical executable read was incomplete"), err)
	}
	after, err := file.Stat()
	if err != nil || apkTransitionStat(after.Sys().(*syscall.Stat_t)) != apkTransitionStat(status) {
		return empty, errors.New("historical executable changed during observation")
	}
	return nativeActivationRuntimeFile{apkTransitionStat(status), hex.EncodeToString(hash.Sum(nil))}, nil
}

// A traced exec stops before executing any source instruction if the kernel
// unexpectedly allows it. Only ETXTBSY is a positive write-exclusion witness;
// an executable filesystem, LSM refusal or successful exec is not substituted.
func attestHistoricalNativeExecExclusion(ctx context.Context, file *os.File) error {
	if ctx == nil || file == nil {
		return errors.New("historical exec exclusion is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	command := exec.Command("/proc/self/fd/3", "--version") // #nosec G204 -- exact pinned source descriptor; ptrace stops before source code
	command.ExtraFiles = []*os.File{file}
	command.Dir = "/"
	command.Env = []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	command.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := command.Start(); err != nil {
		if errors.Is(err, syscall.ETXTBSY) {
			return ctx.Err()
		}
		return errors.Join(errors.New("kernel did not prove historical executable write exclusion"), err)
	}
	// Successful exec is stopped by PTRACE_TRACEME, never released to user code.
	// Reap it before releasing the thread that owns the trace relationship.
	killErr := command.Process.Kill()
	waitErr := command.Wait()
	if killErr != nil || waitErr == nil {
		return errors.Join(errors.New("unexpected historical exec could not be conclusively stopped"), killErr, waitErr)
	}
	return errors.New("kernel permits exec of an open writable source; historical migration is unsupported")
}

// journal must durably record the exact intent before the sole fchmod effect.
// Failure after that point leaves the source fenced for separately approved
// recovery. Close never restores permissions and never writes source bytes.
func acquireHistoricalNativeExecutable(ctx context.Context, host, name string, expected nativeActivationRuntimeFile, journal func(nativeHistoricalExecutableIntent) error) (_ *nativeHistoricalExecutable, result error) {
	if ctx == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host || name != qualificationPackageCLIPath || journal == nil || !validSHA256(expected.SHA256) {
		return nil, errors.New("historical executable custody requires exact source and durable intent")
	}
	attempt, err := prepareNativeExecutableFence(ctx, host, name, expected)
	defer func() {
		if result != nil {
			result = errors.Join(result, attempt.close())
		}
	}()
	if err != nil {
		return nil, err
	}
	intent := nativeHistoricalExecutableIntent{"syswarden-native-executable-fence/v1", nativeHistoricalExecutionFence, name, expected, expected.Identity.Mode &^ 0111}
	if err := journal(intent); err != nil {
		return nil, err
	}
	if err := attempt.commit(ctx); err != nil {
		return nil, err
	}
	return attempt.image, nil
}

func (owner *nativeHistoricalExecutable) Validate(replaced bool) error {
	if owner == nil || owner.root == nil || owner.file == nil {
		return errors.New("historical executable custody is unavailable")
	}
	actual, err := historicalNativeFile(owner.file)
	if err != nil {
		return err
	}
	expected := owner.fenced
	if replaced {
		if actual.Identity.Links != 0 {
			return errors.New("historical executable inode remains linked after payload replacement")
		}
		actual.Identity.Links = expected.Identity.Links
		actual.Identity.ChangedSec = expected.Identity.ChangedSec
		actual.Identity.ChangedNS = expected.Identity.ChangedNS
	} else {
		named, err := owner.root.Lstat(owner.path)
		if err != nil || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != expected.Identity {
			return errors.New("historical source executable pathname changed")
		}
	}
	if actual != expected {
		return errors.New("historical executable fence changed")
	}
	return nil
}

func (owner *nativeHistoricalExecutable) Close() error {
	if owner == nil {
		return nil
	}
	var result error
	if owner.file != nil {
		result = errors.Join(result, owner.file.Close())
		owner.file = nil
	}
	if owner.root != nil {
		result = errors.Join(result, owner.root.Close())
		owner.root = nil
	}
	return result
}

// Callers must retain a fresh, exact recovery approval before this bounded
// restoration. Repeating it after an interruption does not rewrite timestamps.
func (owner *nativeHistoricalExecutable) restoreOriginalPermissions() error {
	if err := owner.Validate(false); err != nil {
		return err
	}
	if owner.fenced.Identity.Mode != owner.original.Identity.Mode {
		if owner.fenced.Identity.Mode != owner.original.Identity.Mode&^0111 {
			return errors.New("historical restoration permission tuple changed")
		}
		if err := owner.file.Chmod(os.FileMode(owner.original.Identity.Mode & 0777)); err != nil {
			return err
		}
		if err := owner.file.Sync(); err != nil {
			return err
		}
	}
	actual, err := historicalNativeFile(owner.file)
	if err != nil {
		return err
	}
	normalized := actual
	normalized.Identity.ChangedSec = owner.original.Identity.ChangedSec
	normalized.Identity.ChangedNS = owner.original.Identity.ChangedNS
	if normalized != owner.original {
		return errors.New("historical source restoration changed more than declared permissions")
	}
	owner.fenced = actual
	return owner.Validate(false)
}
