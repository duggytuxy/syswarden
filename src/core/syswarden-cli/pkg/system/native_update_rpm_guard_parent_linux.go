//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"time"

	"golang.org/x/sys/unix"
)

// The session owns the direct child until all cancellation callbacks and group
// signalling have completed. A serialized ready frame never owns that child.
type nativeRPMGuardProcess struct {
	command                                 *exec.Cmd
	capture                                 *apkNativeOutput
	output                                  qualificationBoundedBuffer
	installer                               *nativeUpdateInstallerCustody
	startup                                 *nativeRPMStartupCustody
	loader                                  *nativeRPMCLILoaderCustody
	loaderContract                          *nativeRPMLoaderContract
	lockParent, packageParent               *pinnedServiceDirectory
	lock, archive, authorization, readiness *os.File
	ready                                   nativeRPMGuardReady
	join                                    func()
	releaseCreator                          func()
	authorized                              bool
	closed                                  bool
	captureDrained                          bool
}

func (g *nativeRPMGuardProcess) Close(ctx context.Context, prior error) error {
	if g == nil || g.closed {
		return prior
	}
	g.closed = true
	if g.join != nil {
		g.join()
		g.join = nil
	}
	// No callback can signal this process group after the owned-child reap.
	if g.command != nil && g.command.Process != nil {
		prior = finishAPKNativeProcess(ctx, g.command, g.capture, errors.Join(prior, errors.New("RPM guard closed before complete native handoff")))
		g.command = nil
		g.captureDrained = true
	}
	if g.releaseCreator != nil {
		g.releaseCreator()
		g.releaseCreator = nil
	}
	for _, f := range []*os.File{g.lock, g.archive, g.authorization, g.readiness} {
		if f != nil {
			if err := f.Close(); !errors.Is(err, os.ErrClosed) {
				prior = errors.Join(prior, err)
			}
		}
	}
	if g.capture != nil {
		for _, f := range []*os.File{g.capture.read, g.capture.write} {
			if err := f.Close(); !errors.Is(err, os.ErrClosed) {
				prior = errors.Join(prior, err)
			}
		}
		if !g.captureDrained {
			prior = errors.Join(prior, <-g.capture.done)
			g.captureDrained = true
		}
	}
	return errors.Join(prior, g.installer.Close(), closeAPKExecutionDirectory(g.lockParent), closeAPKExecutionDirectory(g.packageParent))
}

func startNativeRPMGuard(ctx context.Context, h *nativeUpdateHandoff) (_ *nativeRPMGuardProcess, result error) {
	if ctx == nil || h == nil || h.plan == nil || h.plan.Format != packageFormatRPM || h.execution.RPMContract == nil || h.execution.RPMContract.Guard == nil || !validSHA256(h.digest) {
		return nil, errors.New("RPM guard lacks an approved execution")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	contract := h.execution.RPMContract.Guard
	if h.execution.RPMContract.Schema != "syswarden-rpm-execution-contract/v3" || contract.Schema != "syswarden-rpm-native-guard-contract/v2" || validateNativeRPMGuardContract(contract, h.execution.RPMContract.Review) != nil || h.rpm == nil {
		return nil, errors.New("RPM guard startup and runtime binding differs")
	}
	g := &nativeRPMGuardProcess{}
	defer func() {
		if result != nil {
			result = g.Close(ctx, result)
		}
	}()
	var err error
	if h.rpm.startup == nil {
		h.rpm.startup, err = holdNativeRPMStartup(ctx, h.rpm.state)
		if err != nil {
			return nil, err
		}
	}
	g.startup = h.rpm.startup
	if !reflect.DeepEqual(g.startup.contract, contract.Startup) {
		return nil, errors.New("RPM startup differs from the exact reviewed census")
	}
	if err := compareNativeRPMLoaderContract(ctx, h.rpm, contract.Loader); err != nil {
		return nil, err
	}
	g.loader = h.rpm.loader
	g.loaderContract = contract.Loader
	g.installer, err = holdNativeUpdateInstaller("/usr/bin/rpm")
	if err != nil {
		return nil, err
	}
	if g.installer.expected != contract.Installer {
		return nil, errors.New("RPM guard installer differs from review")
	}
	g.lockParent, err = openExistingPinnedServiceDirectory(filepath.Dir(nativeRPMTransactionLockPath))
	if err != nil {
		return nil, err
	}
	// No O_CREATE and no parent-held POSIX lock: this descriptor only identifies
	// the existing native inode and allows independent kernel-owner checks.
	g.lock, err = g.lockParent.root.OpenFile(filepath.Base(nativeRPMTransactionLockPath), os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	identity, err := nativeRPMGuardLockIdentity(g.lock)
	if err != nil || identity != contract.Lock {
		return nil, errors.Join(errors.New("RPM native lock changed after review"), err)
	}
	packagePath := filepath.Join(h.plan.retainedPath, "candidate", h.plan.Candidate.Artifact.Filename)
	if len(h.execution.RPMContract.Arguments) != 2 || h.execution.RPMContract.Arguments[1] != packagePath {
		return nil, errors.New("RPM guard package role differs from its retained preparation")
	}
	g.packageParent, err = openNativeUpdateDirectory(filepath.Dir(packagePath))
	if err != nil {
		return nil, err
	}
	g.archive, err = g.packageParent.root.OpenFile(filepath.Base(packagePath), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := verifySecurePackageForInstallation(g.archive, packagePath, h.plan.Candidate.Artifact, 0); err != nil {
		return nil, err
	}
	authorizationRead, authorizationWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	g.authorization = authorizationWrite
	defer authorizationRead.Close()
	readinessRead, readinessWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	g.readiness = readinessRead
	defer readinessWrite.Close()
	command := exec.Command("/proc/self/exe", NativeRPMTransactionGuardArgument, h.digest) // #nosec G204 -- fixed self-child and validated execution digest
	command.Dir = contract.WorkingDirectory
	command.Env = []string{"GOMAXPROCS=2", "LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	command.ExtraFiles = []*os.File{authorizationRead, readinessWrite, g.installer.file, g.archive, g.lock}
	g.command = command
	g.output.limit = 16 << 20
	g.capture, err = prepareAPKNativeOutput(command, &g.output)
	if err != nil {
		return nil, err
	}
	if err := nativeUpdateValidateAuthority(h.directory, h.digest, h.armed, false); err != nil {
		return nil, err
	}
	if err := errors.Join(g.installer.Validate(), verifyNativeRPMGuardInstaller(g.installer.file)); err != nil {
		return nil, err
	}
	if err := compareNativeRPMLoaderContract(ctx, h.rpm, contract.Loader); err != nil {
		return nil, err
	}
	g.releaseCreator, err = startNativeRPMGuardChild(command)
	if err != nil {
		closeErr := g.capture.close()
		drainErr := <-g.capture.done
		g.captureDrained = true
		return nil, errors.Join(err, closeErr, drainErr)
	}
	g.join = retainNativeHookCancellation(ctx, func() {
		_ = stopAPKNativeChild(command.Process.Pid)
		_ = g.authorization.Close()
		_ = g.readiness.Close()
	})
	if err := errors.Join(authorizationRead.Close(), readinessWrite.Close(), g.capture.write.Close()); err != nil {
		return nil, err
	}
	limit := time.Now().Add(nativeRPMGuardWaitLimit)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(limit) {
		limit = deadline
	}
	if err := g.readiness.SetReadDeadline(limit); err != nil {
		return nil, err
	}
	if err := readNativeRPMGuardFrame(g.readiness, &g.ready); err != nil {
		return nil, err
	}
	if g.ready.Schema != "syswarden-rpm-guard-ready/v1" || g.ready.ExecutionSHA256 != h.digest || g.ready.Child.PID != command.Process.Pid || !validSHA256(g.ready.Nonce) {
		return nil, errors.New("RPM guard readiness frame has unrelated authority")
	}
	observed, err := observeAPKNativeProcess(ctx, command.Process.Pid)
	if err != nil || observed != g.ready.Child || observed.ParentPID != h.armed.Coordinator.PID || observed.Executable != h.armed.Coordinator.Executable {
		return nil, errors.New("RPM guard readiness is not its exact retained child")
	}
	if err := requireNativeRPMGuardOwner(g.lock, g.ready); err != nil {
		return nil, err
	}
	if err := errors.Join(g.installer.Validate(), verifyNativeRPMGuardInstaller(g.installer.file)); err != nil {
		return nil, err
	}
	return g, nil
}

func (g *nativeRPMGuardProcess) Revalidate(ctx context.Context) error {
	if g == nil || g.closed || g.command == nil || g.command.Process == nil || g.authorized || ctx == nil {
		return errors.New("RPM guard is not awaiting one live authorization")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	actual, err := observeAPKNativeProcess(ctx, g.command.Process.Pid)
	if err != nil || actual != g.ready.Child {
		return errors.New("RPM guard child changed before authorization")
	}
	if err := errors.Join(g.installer.Validate(), verifyNativeRPMGuardInstaller(g.installer.file)); err != nil {
		return err
	}
	if g.startup == nil || g.loader == nil || g.loader.consumer == nil || g.loader.consumer.loader != g.loader {
		return errors.New("RPM guard startup custody is absent")
	}
	return errors.Join(g.startup.Revalidate(ctx), compareNativeRPMLoaderContract(ctx, g.loader.consumer, g.loaderContract), requireNativeRPMGuardOwner(g.lock, g.ready))
}

// Authorize consumes live custody once. The file records the decision, while
// the already held pipe and nonce deliver authority to this exact child only.
// Public RPM dispatch remains refused until the native guard and trigger gates
// are admitted. No serialized observation calls this method by itself.
func (g *nativeRPMGuardProcess) Authorize(ctx context.Context, h *nativeUpdateHandoff) (result error) {
	if ctx == nil {
		return errors.New("RPM live authorization context is absent")
	}
	defer func() {
		if result != nil && g != nil {
			result = g.Close(ctx, result)
		}
	}()
	if h == nil || h.rpm == nil || h.rpmDelta == nil || h.execution.RPMContract == nil || h.execution.RPMContract.Guard == nil || g == nil || g.ready.ExecutionSHA256 != h.digest || g.loader == nil || g.loader != h.rpm.loader || g.loader.consumer != h.rpm || !reflect.DeepEqual(g.loaderContract, h.execution.RPMContract.Guard.Loader) {
		return errors.New("RPM live authorization lacks its exact execution owner")
	}
	if err := g.Revalidate(ctx); err != nil {
		return err
	}
	if err := nativeUpdateValidateAuthority(h.directory, h.digest, h.armed, false); err != nil {
		return err
	}
	if err := compareNativeRPMExecutionProof(ctx, h.execution.RPMContract, h.rpm, h.rpmDelta); err != nil {
		return err
	}
	// Query again through the retained source while the native lock is now
	// owned by the waiting child. Keep the prior raw full proof unchanged.
	fresh, err := observeNativeRPMStateWithSource(ctx, h.rpm.source)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(fresh, h.rpm.state) {
		return errors.New("RPM inputs changed between retained observation and native exclusion")
	}
	if err := g.Revalidate(ctx); err != nil {
		return err
	}
	receipt := nativeRPMGuardAuthorization{Schema: "syswarden-rpm-guard-authorization/v1", ExecutionSHA256: h.digest, ApprovalSHA256: h.armed.ApprovalSHA256, FreshProofSHA256: fresh.ProofSHA256, Guard: g.ready}
	if err := releaseNativeRPMDatabaseForGuard(ctx, h.rpm, g); err != nil {
		return err
	}
	if err := h.rpmDelta.RecordGuardAuthorization(ctx, h, receipt); err != nil {
		return err
	}
	if err := errors.Join(g.Revalidate(ctx), h.rpm.Revalidate(ctx), nativeUpdateValidateAuthority(h.directory, h.digest, h.armed, false)); err != nil {
		return err
	}
	// Every failure after this point terminates the owned child. Never retry
	// a partially written authorization frame or re-arm the same nonce.
	g.authorized = true
	if err := writeNativeRPMGuardFrame(g.authorization, receipt); err != nil {
		return err
	}
	return g.authorization.Close()
}
