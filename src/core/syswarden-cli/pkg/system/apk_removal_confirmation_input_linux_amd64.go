//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const apkRemovalConfirmationInputProfile = "linux-anonymous-fifo-rdwr-self-writer-v1"

// The native FD0 is explicitly O_RDWR, so it retains its own writer reference.
// Loss of every outside writer cannot become EOF while native still owns FD0.
// The fixed admitted APK only reads this descriptor. Only the separate held
// first-hook phase confirms once; no extra writer is inherited above FD0.
// Normal cancellation still aborts/reaps the family before closing references.
type apkRemovalConfirmationInput struct {
	mu                 sync.Mutex
	owner              *apkRemovalConfirmationInput
	read, write        *os.File
	pipe               apkTransitionIdentity
	profile            string
	parent             apkNativeProcess
	expectedNative     nativeActivationRuntimeFile
	family             *apkRemovalFamilyController
	native             *apkRemovalFamilyNativeHeld
	output             *os.File
	snapshot           *os.File
	binding            apkRemovalSnapshotBinding
	snapshotSHA256     string
	failed, closed     bool
	confirmed          bool
	guardedDiagnostics *apkRemovalDiagnostics
}

type apkRemovalConfirmationObservation struct {
	Profile        string                       `json:"profile"`
	Native         apkNativeProcess             `json:"native"`
	Input          apkTransitionIdentity        `json:"input"`
	Output         apkRemovalOutputObservation  `json:"output"`
	Summary        apkRemovalSummaryObservation `json:"summary"`
	SnapshotSHA256 string                       `json:"snapshot_sha256"`
}

// Readiness polling supplies no authority. Only Observe below binds complete
// original native/output/input evidence after the exact prompt is available.
func (c *apkRemovalConfirmationInput) AwaitPrompt(ctx context.Context, warnings []string) (apkRemovalConfirmationObservation, error) {
	var empty apkRemovalConfirmationObservation
	if c == nil || c.owner != c || ctx == nil || c.output == nil || c.family == nil {
		return empty, errors.New("APK confirmation wait requires its original launched input owner")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return empty, errors.New("APK confirmation wait requires a finite deadline")
	}
	for {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		select {
		case <-c.family.done:
			return empty, errors.Join(errors.New("APK family ended before its exact confirmation prompt"), c.family.final.Err)
		default:
		}
		info, err := c.output.Stat()
		if err != nil || info.Size() < 0 || info.Size() > 1<<20 {
			return empty, errors.Join(errors.New("APK confirmation output exceeds its fixed readiness bound"), err)
		}
		if info.Size() > 0 {
			raw, err := io.ReadAll(io.NewSectionReader(c.output, 0, info.Size()))
			if err != nil {
				return empty, err
			}
			if bytes.HasSuffix(raw, []byte("Do you want to continue [Y/n]? ")) {
				return c.Observe(ctx, warnings)
			}
		}
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return empty, ctx.Err()
		case <-timer.C:
		}
	}
}

// Pre-lock input custody has no world/database snapshot and grants no prompt,
// origin or native-resume authority. It only preserves the exact blocking FD0
// lifetime while the original traced process reaches its held lock boundary.
func newAPKRemovalPrelockConfirmationInput(ctx context.Context, parent apkNativeProcess, expected nativeActivationRuntimeFile, output *os.File) (_ *apkRemovalConfirmationInput, result error) {
	if ctx == nil || parent.PID != os.Getpid() || output == nil || !validSHA256(expected.SHA256) {
		return nil, errors.New("APK pre-lock confirmation input lacks its original source and output")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK pre-lock confirmation input requires a finite operation deadline")
	}
	flags, err := unix.FcntlInt(output.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_PATH != 0 {
		return nil, errors.Join(errors.New("APK confirmation output must be retained read-only"), err)
	}
	c := &apkRemovalConfirmationInput{parent: parent, expectedNative: expected, profile: apkRemovalConfirmationInputProfile}
	c.owner = c
	defer func() {
		if result != nil {
			result = errors.Join(result, c.closeReferences())
		}
	}()
	for _, pair := range []struct {
		input  *os.File
		output **os.File
	}{{output, &c.output}} {
		fd, err := unix.FcntlInt(pair.input.Fd(), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		*pair.output = os.NewFile(uintptr(fd), "apk-confirmation-original-input")
	}
	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC); err != nil {
		return nil, err
	}
	c.read = os.NewFile(uintptr(pipeFDs[0]), "apk-confirmation-original-read")
	c.write = os.NewFile(uintptr(pipeFDs[1]), "apk-confirmation-original-write")
	info, err := c.read.Stat()
	if err != nil {
		return nil, err
	}
	c.pipe = apkTransitionStat(info.Sys().(*syscall.Stat_t))
	// Opening this original anonymous pipe through kernel procfs gives only
	// standard input a read/write reference. Do not use O_NONBLOCK for native's
	// fgetc: an empty pipe must block rather than become a stdio error/EOF.
	selfWriter, err := openAPKRemovalConfirmationSelfWriter(c.read)
	if err != nil {
		return nil, err
	}
	oldRead := c.read
	c.read = selfWriter
	if err := oldRead.Close(); err != nil {
		return nil, err
	}
	if err := c.checkPipe(); err != nil {
		return nil, err
	}
	return c, nil
}

func openAPKRemovalConfirmationSelfWriter(original *os.File) (file *os.File, result error) {
	if original == nil {
		return nil, errors.New("APK self-writer input requires its original pipe descriptor")
	}
	raw, err := original.SyscallConn()
	if err != nil {
		return nil, err
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return nil, err
	}
	var descriptors *os.File
	defer func() {
		if descriptors != nil {
			result = errors.Join(result, descriptors.Close())
		}
		result = errors.Join(result, proc.Close())
		if result != nil && file != nil {
			result = errors.Join(result, file.Close())
			file = nil
		}
	}()
	descriptors, err = proc.Open("self/fd")
	if err != nil {
		return nil, err
	}
	var identity apkTransitionIdentity
	var inspectErr error
	openedFD := -1
	// SyscallConn does not normalize flags. Calling File.Fd on an observed
	// pollable pipe could remove O_NONBLOCK and conceal a hostile input.
	err = raw.Control(func(fd uintptr) {
		var before syscall.Stat_t
		flags, flagErr := unix.FcntlInt(fd, unix.F_GETFL, 0)
		statErr := syscall.Fstat(int(fd), &before)
		identity = apkTransitionStat(&before)
		if fd > 1<<31-1 || statErr != nil || flagErr != nil || identity.Mode&unix.S_IFMT != unix.S_IFIFO || flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_NONBLOCK != 0 {
			inspectErr = errors.Join(errors.New("APK self-writer input requires an original blocking read pipe"), statErr, flagErr)
			return
		}
		openedFD, inspectErr = unix.Openat(int(descriptors.Fd()), strconv.FormatUint(uint64(fd), 10), unix.O_RDWR|unix.O_CLOEXEC, 0)
	})
	if err != nil || inspectErr != nil {
		if openedFD >= 0 {
			inspectErr = errors.Join(inspectErr, unix.Close(openedFD))
		}
		return nil, errors.Join(err, inspectErr)
	}
	var opened syscall.Stat_t
	statErr := syscall.Fstat(openedFD, &opened)
	flags, flagErr := unix.FcntlInt(uintptr(openedFD), unix.F_GETFL, 0)
	fdFlags, fdErr := unix.FcntlInt(uintptr(openedFD), unix.F_GETFD, 0)
	if statErr != nil || flagErr != nil || fdErr != nil || apkTransitionStat(&opened) != identity || flags&unix.O_ACCMODE != unix.O_RDWR || flags&unix.O_NONBLOCK != 0 || fdFlags&unix.FD_CLOEXEC == 0 {
		return nil, errors.Join(errors.New("APK self-writer input did not retain the exact blocking FIFO profile"), statErr, flagErr, fdErr, unix.Close(openedFD))
	}
	return os.NewFile(uintptr(openedFD), "apk-confirmation-self-writer"), nil
}

func (c *apkRemovalConfirmationInput) bindController(family *apkRemovalFamilyController) error {
	if c == nil {
		return errors.New("APK confirmation input owner is absent")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owner != c || c.family != nil || family == nil || c.failed || c.closed {
		return errors.New("APK confirmation input controller binding is one-shot")
	}
	if err := c.checkPipe(); err != nil {
		return err
	}
	c.family = family
	return nil
}

func (c *apkRemovalConfirmationInput) checkPipe() error {
	if c == nil || c.owner != c || c.read == nil || c.write == nil || c.closed || c.profile != apkRemovalConfirmationInputProfile || c.pipe.Mode&unix.S_IFMT != unix.S_IFIFO {
		return errors.New("APK confirmation input lost its original open pipe")
	}
	for _, endpoint := range []struct {
		file   *os.File
		access int
	}{{c.read, unix.O_RDWR}, {c.write, unix.O_WRONLY}} {
		info, err := endpoint.file.Stat()
		if err != nil || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != c.pipe {
			return errors.Join(errors.New("APK confirmation pipe inode changed"), err)
		}
		flags, err := unix.FcntlInt(endpoint.file.Fd(), unix.F_GETFL, 0)
		if err != nil || flags&unix.O_ACCMODE != endpoint.access || flags&unix.O_NONBLOCK != 0 {
			return errors.Join(errors.New("APK confirmation pipe endpoint direction changed"), err)
		}
	}
	return nil
}

// This is a live observation while native retains its own FD0 writer. It provides
// neither native lock custody nor permission to confirm. The separate keeper
// must obtain the actual native OFD before any gate publication is admitted.
func (c *apkRemovalConfirmationInput) Observe(ctx context.Context, warnings []string) (_ apkRemovalConfirmationObservation, result error) {
	var empty apkRemovalConfirmationObservation
	if c == nil {
		return empty, errors.New("APK confirmation input owner is absent")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer func() {
		if result != nil {
			c.failed = true
		}
	}()
	if c.owner != c || c.failed || c.closed || c.family == nil || ctx == nil || c.snapshot == nil || c.binding.PID != c.parent.PID {
		return empty, errors.New("APK confirmation input observation lost original custody")
	}
	if c.guardedDiagnostics != nil && (warnings == nil || len(warnings) != 0) {
		return empty, errors.New("APK guarded prompt requires an explicit empty warning list")
	}
	if err := c.checkPipe(); err != nil {
		return empty, err
	}
	parent, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || parent != c.parent {
		return empty, errors.Join(errors.New("APK confirmation original supervisor changed"), err)
	}
	native, err := observeAPKNativeProcess(ctx, c.family.PID)
	if err != nil || native.ParentPID != c.parent.PID || native.Executable != c.expectedNative {
		return empty, errors.Join(errors.New("APK confirmation native executable differs from admitted startup"), err)
	}
	if c.native == nil {
		c.native, err = c.family.RetainNative(ctx, native)
		if err != nil {
			return empty, err
		}
	} else if c.native.family != c.family || c.native.native != native {
		return empty, errors.New("APK confirmation original traced native changed")
	}
	if err := validateAPKRemovalProcessHandle(ctx, c.native.handle, native); err != nil {
		return empty, err
	}
	inputFD, err := unix.PidfdGetfd(int(c.native.handle.Fd()), 0, 0)
	if err != nil {
		return empty, err
	}
	// Inspect the raw duplicate before any os.File wrapping or Fd call. This
	// shares native's open-file description and must never normalize its flags.
	flags, flagsErr := unix.FcntlInt(uintptr(inputFD), unix.F_GETFL, 0)
	var inputStat syscall.Stat_t
	statErr := syscall.Fstat(inputFD, &inputStat)
	closeErr := unix.Close(inputFD)
	if statErr != nil || flagsErr != nil || closeErr != nil || flags&unix.O_ACCMODE != unix.O_RDWR || flags&unix.O_NONBLOCK != 0 || apkTransitionStat(&inputStat) != c.pipe {
		return empty, errors.Join(errors.New("APK native stdin differs from the retained blocking self-writer pipe"), statErr, flagsErr, closeErr)
	}
	var output apkRemovalOutputObservation
	var raw []byte
	if c.guardedDiagnostics != nil {
		output, raw, err = observeAPKRemovalGuardedOutput(ctx, c.guardedDiagnostics, native, c.native.handle, c.binding.Selected.PackageName)
	} else {
		output, raw, err = observeAPKRemovalOutput(ctx, c.output, native, c.binding.Selected.PackageName)
	}
	if err != nil {
		return empty, err
	}
	original, err := readAPKRemovalOriginalSnapshot(c.snapshot, c.snapshotSHA256, c.binding)
	if err != nil {
		return empty, err
	}
	summary, err := observeAPKRemovalConfirmationSummary(raw, original.World, original.Database, c.binding.Selected, warnings)
	if err != nil {
		return empty, err
	}
	if err := c.checkPipe(); err != nil {
		return empty, err
	}
	if err := validateAPKRemovalProcessHandle(ctx, c.native.handle, native); err != nil {
		return empty, err
	}
	select {
	case <-c.family.done:
		return empty, errors.New("APK confirmation family ended during observation")
	default:
	}
	if c.guardedDiagnostics != nil {
		if err := c.family.lockBoundary.checkNativeRepositories(ctx, int(c.native.handle.Fd())); err != nil {
			return empty, err
		}
	}
	return apkRemovalConfirmationObservation{c.profile, native, c.pipe, output, summary, c.snapshotSHA256}, ctx.Err()
}

func (c *apkRemovalConfirmationInput) closeReferences() error {
	var result error
	for _, file := range []*os.File{c.read, c.write, c.output, c.snapshot} {
		if file != nil {
			result = errors.Join(result, file.Close())
		}
	}
	if c.native != nil {
		result = errors.Join(result, c.native.Close())
	}
	return result
}

func (c *apkRemovalConfirmationInput) CloseAfterReaping(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owner != c || ctx == nil {
		return errors.New("APK confirmation closure lacks the original owner and cleanup context")
	}
	if c.closed {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.family != nil {
		select {
		case <-c.family.done:
		default:
			return errors.New("APK confirmation writer cannot close before actual family cleanup")
		}
		final := c.family.final.Record
		if !final.CleanupComplete || final.Root != 0 && (!final.OriginalGroupsReaped || !final.WaitChildrenExhausted) {
			return errors.New("APK confirmation writer retains incomplete family cleanup debt")
		}
	}
	if c.native != nil {
		reaped, err := apkRemovalOriginalProcessReaped(ctx, c.native.handle)
		if err != nil || !reaped {
			return errors.Join(errors.New("APK confirmation writer retains an unreaped original native"), err)
		}
	}
	c.closed = true
	return c.closeReferences()
}

func (c *apkRemovalConfirmationInput) Abort(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.owner != c || c.closed {
		c.mu.Unlock()
		return errors.New("APK confirmation abort lacks its original open owner")
	}
	c.failed = true
	family := c.family
	c.mu.Unlock()
	if family == nil {
		return c.CloseAfterReaping(ctx)
	}
	final := family.Close(ctx)
	return errors.Join(final.Err, c.CloseAfterReaping(ctx))
}
