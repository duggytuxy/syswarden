//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// The supervisor retains the original read-only reference until its traced
// family is reaped. Reopening an independently sealed empty inode cannot
// reproduce the physical identity captured from the construction descriptor.
type apkRemovalEmptyRepositories struct {
	owner          *apkRemovalEmptyRepositories
	supervisor     apkNativeProcess
	read, retained *os.File
	binding        apkRemovalRepositoryBinding
	family         *apkRemovalFamilyController
	closed         bool
	closeErr       error
}

func attestAPKRemovalRepositoryDescriptor(fd uintptr, binding apkRemovalRepositoryBinding, descriptorFlags int) error {
	if !binding.valid() || descriptorFlags != 0 && descriptorFlags != unix.FD_CLOEXEC {
		return errors.New("APK empty repository binding is invalid")
	}
	var status syscall.Stat_t
	if err := syscall.Fstat(int(fd), &status); err != nil {
		return err
	}
	flags, flagErr := unix.FcntlInt(fd, unix.F_GETFL, 0)
	actualFlags, descriptorErr := unix.FcntlInt(fd, unix.F_GETFD, 0)
	seals, sealErr := unix.FcntlInt(fd, unix.F_GET_SEALS, 0)
	if apkTransitionStat(&status) != binding.Identity || flags&^(unix.O_LARGEFILE|0100000) != unix.O_RDONLY || actualFlags != descriptorFlags || seals != binding.Seals || flagErr != nil || descriptorErr != nil || sealErr != nil {
		return errors.Join(errors.New("APK empty repository descriptor differs from the original sealed read-only object"), flagErr, descriptorErr, sealErr)
	}
	var first [1]byte
	n, err := unix.Pread(int(fd), first[:], 0)
	if err != nil || n != 0 || apkTransitionDigest(first[:n]) != binding.SHA256 {
		return errors.Join(errors.New("APK sealed repository content differs from the empty digest"), err)
	}
	if err := syscall.Fstat(int(fd), &status); err != nil || apkTransitionStat(&status) != binding.Identity {
		return errors.Join(errors.New("APK empty repository metadata changed during attestation"), err)
	}
	return nil
}

func newAPKRemovalEmptyRepositories(ctx context.Context, supervisor apkNativeProcess) (owned *apkRemovalEmptyRepositories, result error) {
	if ctx == nil || ctx.Err() != nil || supervisor.PID != os.Getpid() || os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK empty repository construction requires the original root supervisor")
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("APK empty repository construction requires a bounded launch context")
	}
	current, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || current != supervisor {
		return nil, errors.Join(errors.New("APK empty repository supervisor identity changed"), err)
	}
	r := &apkRemovalEmptyRepositories{supervisor: supervisor}
	r.owner = r
	defer func() {
		if result != nil {
			if r.retained != nil {
				result = errors.Join(result, r.retained.Close())
			}
			owned = nil
		}
	}()
	fd, err := unix.MemfdCreate("syswarden-apk-empty-repositories", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return nil, err
	}
	writable := os.NewFile(uintptr(fd), "apk-empty-repository-construction")
	defer func() { result = errors.Join(result, writable.Close()) }()
	if err := writable.Chmod(0400); err != nil {
		return nil, err
	}
	if _, err := unix.FcntlInt(writable.Fd(), unix.F_ADD_SEALS, apkRemovalRepositorySeals); err != nil {
		return nil, err
	}
	info, err := writable.Stat()
	if err != nil {
		return nil, err
	}
	r.binding = apkRemovalRepositoryBinding{Descriptor: apkRemovalRepositoryFD, Identity: apkTransitionStat(info.Sys().(*syscall.Stat_t)), SHA256: apkRemovalRepositorySHA256, Seals: apkRemovalRepositorySeals}
	r.read, err = openAPKRemovalEmptyRepositoryRead(writable, r.binding)
	if err != nil {
		return nil, err
	}
	r.retained = r.read
	return r, ctx.Err()
}

// Check the new read-only description against the original construction inode.
// On failure only the newly opened references belong to this function.
func openAPKRemovalEmptyRepositoryRead(source *os.File, binding apkRemovalRepositoryBinding) (owned *os.File, result error) {
	var read *os.File
	defer func() {
		if result != nil && read != nil {
			result = errors.Join(result, read.Close())
			owned = nil
		}
	}()
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	descriptors, err := proc.Open("self/fd")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, descriptors.Close()) }()
	readFD, err := unix.Openat(int(descriptors.Fd()), strconv.FormatUint(uint64(source.Fd()), 10), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	read = os.NewFile(uintptr(readFD), "apk-original-empty-repositories")
	if err := attestAPKRemovalRepositoryDescriptor(read.Fd(), binding, unix.FD_CLOEXEC); err != nil {
		return nil, err
	}
	return read, nil
}

func (r *apkRemovalEmptyRepositories) check(ctx context.Context, supervisor apkNativeProcess) error {
	if r == nil || r.owner != r || r.closed || r.read == nil || r.read != r.retained || ctx == nil || supervisor != r.supervisor || supervisor.PID != os.Getpid() || os.Geteuid() != 0 || os.Getegid() != 0 {
		return errors.New("APK empty repository lost its original supervisor or descriptor owner")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return attestAPKRemovalRepositoryDescriptor(r.read.Fd(), r.binding, unix.FD_CLOEXEC)
}

func (r *apkRemovalEmptyRepositories) CloseAfterReaping(ctx context.Context) error {
	if r == nil || r.owner != r || ctx == nil || r.supervisor.PID != os.Getpid() {
		return errors.New("APK empty repository closure lacks its original supervisor")
	}
	if r.closed {
		return r.closeErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.family != nil {
		select {
		case <-r.family.done:
		default:
			return errors.New("APK empty repository retains an unreaped original family")
		}
		record := r.family.final.Record
		if !record.CleanupComplete || record.Root != 0 && (!record.OriginalGroupsReaped || !record.WaitChildrenExhausted) {
			return errors.New("APK empty repository retains incomplete family cleanup")
		}
	}
	r.closed = true
	r.closeErr = r.retained.Close()
	return r.closeErr
}
