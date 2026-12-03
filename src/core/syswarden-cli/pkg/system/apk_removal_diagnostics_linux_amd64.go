//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkRemovalDiagnosticsLimit = 1 << 20

// Anonymous diagnostics are prospective guarded-launch custody only. They do
// not satisfy the old named-file barrier observer and contain no executable
// image, saved plan or authority. Only native's append-only standard output
// descriptors write; the observer uses an independent read-only description.
type apkRemovalDiagnostics struct {
	mu       *sync.Mutex
	owner    *apkRemovalDiagnostics
	read     *os.File
	write    *os.File
	identity apkTransitionIdentity
	family   *apkRemovalFamilyController
	closed   bool
}

func newAPKRemovalDiagnostics(ctx context.Context) (owned *apkRemovalDiagnostics, result error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("APK diagnostics require a live bounded launch context")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK diagnostics require a finite launch deadline")
	}
	fd, err := unix.MemfdCreate("syswarden-apk-lock-diagnostics-v1", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return nil, err
	}
	original := os.NewFile(uintptr(fd), "apk-anonymous-diagnostics-creation")
	d := &apkRemovalDiagnostics{mu: &sync.Mutex{}}
	d.owner = d
	defer func() {
		if result != nil {
			if d.read != nil {
				result = errors.Join(result, d.read.Close())
			}
			if d.write != nil {
				result = errors.Join(result, d.write.Close())
			}
			owned = nil
		}
	}()
	defer func() { result = errors.Join(result, original.Close()) }()
	if err := original.Chmod(0600); err != nil {
		return nil, err
	}
	if _, err := unix.FcntlInt(original.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		return nil, err
	}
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
	for _, pair := range []struct {
		access int
		out    **os.File
	}{{unix.O_RDONLY, &d.read}, {unix.O_WRONLY | unix.O_APPEND, &d.write}} {
		opened, err := unix.Openat(int(descriptors.Fd()), strconv.Itoa(fd), pair.access|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		*pair.out = os.NewFile(uintptr(opened), "apk-original-anonymous-diagnostics")
	}
	info, err := d.read.Stat()
	if err != nil {
		return nil, err
	}
	d.identity = apkTransitionStat(info.Sys().(*syscall.Stat_t))
	if err := d.check(); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *apkRemovalDiagnostics) check() error {
	if d == nil || d.mu == nil || d.owner != d || d.closed || d.read == nil || d.write == nil || d.identity.Mode != unix.S_IFREG|0600 || d.identity.Links != 0 || int64(d.identity.UID) != int64(os.Geteuid()) || int64(d.identity.GID) != int64(os.Getegid()) || d.identity.Size != 0 {
		return errors.New("APK anonymous diagnostics lost their original private owner")
	}
	for _, pair := range []struct {
		file   *os.File
		access int
	}{{d.read, unix.O_RDONLY}, {d.write, unix.O_WRONLY | unix.O_APPEND}} {
		info, err := pair.file.Stat()
		if err != nil {
			return err
		}
		identity := apkTransitionStat(info.Sys().(*syscall.Stat_t))
		if identity.Size < 0 || identity.Size > apkRemovalDiagnosticsLimit {
			return errors.New("APK anonymous diagnostics exceed their fixed byte bound")
		}
		identity.Size, identity.ModifiedSec, identity.ModifiedNS, identity.ChangedSec, identity.ChangedNS = d.identity.Size, d.identity.ModifiedSec, d.identity.ModifiedNS, d.identity.ChangedSec, d.identity.ChangedNS
		flags, flagsErr := unix.FcntlInt(pair.file.Fd(), unix.F_GETFL, 0)
		seals, sealErr := unix.FcntlInt(pair.file.Fd(), unix.F_GET_SEALS, 0)
		if err != nil || flagsErr != nil || sealErr != nil || identity != d.identity || flags&^(unix.O_LARGEFILE|0100000) != pair.access || seals != unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL|unix.F_SEAL_EXEC {
			return errors.Join(errors.New("APK anonymous diagnostic descriptor or no-exec seals changed"), err, flagsErr, sealErr)
		}
	}
	return nil
}

func (d *apkRemovalDiagnostics) readSnapshot(ctx context.Context) ([]byte, error) {
	if d == nil || d.mu == nil || ctx == nil {
		return nil, errors.New("APK diagnostic observation lacks original ownership")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	info, err := d.read.Stat()
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.NewSectionReader(d.read, 0, info.Size()))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, errors.Join(io.ErrUnexpectedEOF, err)
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	return raw, ctx.Err()
}

func (d *apkRemovalDiagnostics) CloseAfterReaping(ctx context.Context) error {
	if d == nil {
		return nil
	}
	if d.mu == nil {
		return errors.New("APK diagnostics have no original ownership state")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.owner != d || ctx == nil {
		return errors.New("APK diagnostic copy cannot close original custody")
	}
	if d.closed {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.family != nil {
		select {
		case <-d.family.done:
		default:
			return errors.New("APK diagnostics retain an unreaped original family")
		}
		if !d.family.final.Record.CleanupComplete {
			return errors.New("APK diagnostics retain incomplete family cleanup")
		}
	}
	d.closed = true
	return errors.Join(d.read.Close(), d.write.Close())
}
