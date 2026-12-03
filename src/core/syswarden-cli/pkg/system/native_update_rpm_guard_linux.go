//go:build linux

package system

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

const NativeRPMTransactionGuardArgument = "__syswarden-native-rpm-transaction-guard-v1"
const nativeRPMTransactionLockPath = "/usr/lib/sysimage/rpm/.rpm.lock"
const nativeRPMGuardFrameLimit = 8192
const nativeRPMGuardWaitLimit = 120 * time.Second

// This binding is part of the approved execution contract, not a caller's
// alternate installer path or an instruction to create a native lock inode.
type nativeRPMGuardContract struct {
	LoaderSHA256     string                      `json:"loader_sha256,omitempty"`
	Loader           *nativeRPMLoaderContract    `json:"loader,omitempty"`
	Schema           string                      `json:"schema"`
	Installer        nativeActivationRuntimeFile `json:"installer"`
	LockPath         string                      `json:"lock_path"`
	Lock             nativeRPMQueryIdentity      `json:"lock"`
	RuntimeSHA256    string                      `json:"runtime_sha256"`
	StartupSHA256    string                      `json:"startup_sha256"`
	Startup          *nativeRPMStartupContract   `json:"startup"`
	Environment      []string                    `json:"environment"`
	WorkingDirectory string                      `json:"working_directory"`
}
type nativeRPMGuardReady struct {
	Schema          string                 `json:"schema"`
	ExecutionSHA256 string                 `json:"execution_sha256"`
	Child           apkNativeProcess       `json:"child"`
	Lock            nativeRPMQueryIdentity `json:"lock"`
	Nonce           string                 `json:"nonce"`
}
type nativeRPMGuardAuthorization struct {
	Schema           string              `json:"schema"`
	ExecutionSHA256  string              `json:"execution_sha256"`
	ApprovalSHA256   string              `json:"approval_sha256"`
	FreshProofSHA256 string              `json:"fresh_proof_sha256"`
	Guard            nativeRPMGuardReady `json:"guard"`
}

func nativeRPMGuardLockIdentity(file *os.File) (nativeRPMQueryIdentity, error) {
	if file == nil {
		return nativeRPMQueryIdentity{}, errors.New("RPM guard lock descriptor is absent")
	}
	info, err := file.Stat()
	if err != nil {
		return nativeRPMQueryIdentity{}, err
	}
	identity, err := nativeRPMQueryInfo(info, 0, 0, false)
	if err != nil || identity.Size != 0 || identity.Links != 1 || identity.Mode != 0644 {
		return nativeRPMQueryIdentity{}, errors.Join(errors.New("RPM guard requires the protected existing native lock inode"), err)
	}
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDWR {
		return nativeRPMQueryIdentity{}, errors.Join(errors.New("RPM guard lock descriptor is not read-write"), err)
	}
	named, err := os.Lstat(nativeRPMTransactionLockPath)
	if err != nil || !os.SameFile(info, named) {
		return nativeRPMQueryIdentity{}, errors.Join(errors.New("RPM guard lock pathname changed"), err)
	}
	return identity, nil
}

// The parent checks the kernel's owner, not a child-supplied boolean. Closing
// the parent's descriptor cannot release the child's process-associated lock.
func requireNativeRPMGuardOwner(file *os.File, ready nativeRPMGuardReady) error {
	identity, err := nativeRPMGuardLockIdentity(file)
	if err != nil || identity != ready.Lock || ready.Child.PID <= 1 || ready.Child.PID > 1<<31-1 {
		return errors.Join(errors.New("RPM native lock ownership is unbound"), err)
	}
	lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart, Start: 0, Len: 0}
	if err := unix.FcntlFlock(file.Fd(), unix.F_GETLK, &lock); err != nil {
		return err
	}
	if lock.Type != unix.F_WRLCK || lock.Pid != int32(ready.Child.PID) || lock.Start != 0 || lock.Len != 0 {
		return errors.New("RPM guard no longer owns whole-file native exclusion")
	}
	return nil
}

func nativeRPMGuardPipe(fd int, write bool) (_ *os.File, result error) {
	if fd != 3 && fd != 4 {
		return nil, errors.New("RPM guard control descriptor role is invalid")
	}
	var file *os.File
	defer func() {
		if result != nil {
			if file == nil {
				result = errors.Join(result, unix.Close(fd))
			} else {
				result = errors.Join(result, file.Close())
			}
		}
	}()
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return nil, err
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	mode := unix.O_RDONLY
	if write {
		mode = unix.O_WRONLY
	}
	if err != nil || info.Mode&unix.S_IFMT != unix.S_IFIFO || flags&unix.O_ACCMODE != mode {
		return nil, errors.Join(errors.New("RPM guard control channel has the wrong type or direction"), err)
	}
	unix.CloseOnExec(fd)
	// ExtraFiles inherits blocking descriptors. NewFile registers an inherited
	// pipe with Go's deadline poller only if O_NONBLOCK is already set. Validate
	// the exact owned pipe role before changing its open-file-description flags.
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	file = os.NewFile(uintptr(fd), "native-rpm-guard-control")
	if file == nil {
		return nil, errors.New("RPM guard control descriptor is absent")
	}
	return file, nil
}

func readNativeRPMGuardFrame(file *os.File, out any) error {
	raw, err := io.ReadAll(io.LimitReader(file, nativeRPMGuardFrameLimit+1))
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > nativeRPMGuardFrameLimit {
		return errors.New("RPM guard frame exceeds its bound")
	}
	return decodeAPKTransitionJSON(raw, out)
}
func writeNativeRPMGuardFrame(file *os.File, value any) error {
	raw, err := apkExecutionJSON(value)
	if err != nil {
		return err
	}
	if len(raw) > nativeRPMGuardFrameLimit {
		return errors.New("RPM guard frame exceeds its bound")
	}
	n, err := file.Write(raw)
	if err != nil {
		return err
	}
	if n != len(raw) {
		return io.ErrShortWrite
	}
	return nil
}

// Descriptor layout is fixed: authorization read pipe 3, readiness write pipe
// 4, held installer 5, held package 6, existing native lock 7. This child owns
// the POSIX lock after fork and never forks again. Only the same-PID exec may
// follow authorization. No descriptor for the lock inode may close in between.
func RunNativeRPMTransactionGuard(digest string) (result error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 || !validSHA256(digest) {
		return errors.New("RPM transaction guard requires exact root Linux AMD64 authority")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	originalParent := os.Getppid()
	if err := bindNativeRPMGuardParent(originalParent); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), nativeRPMGuardWaitLimit)
	defer cancel()
	directory, preparation, plan, execution, err := loadNativeUpdateExecution(ctx, digest)
	if err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, closeAPKExecutionDirectory(directory), closeAPKExecutionDirectory(preparation))
	}()
	if execution.RPMContract == nil || execution.RPMContract.Guard == nil {
		return errors.New("RPM execution has no approved native guard binding")
	}
	contract := execution.RPMContract.Guard
	if execution.RPMContract.Schema != "syswarden-rpm-execution-contract/v3" || contract.Schema != "syswarden-rpm-native-guard-contract/v2" || validateNativeRPMGuardContract(contract, execution.RPMContract.Review) != nil {
		return errors.New("RPM native guard contract is incomplete")
	}
	if err := validateNativeRPMGuardWorkingDirectory(contract); err != nil {
		return err
	}
	var armed nativeUpdateArmed
	if _, err := nativeUpdateRead(directory, "armed.json", &armed); err != nil {
		return err
	}
	if armed.ExecutionSHA256 != digest || armed.Coordinator.PID != originalParent || os.Getppid() != originalParent {
		return errors.New("RPM guard has an unrelated coordinator")
	}
	if err := nativeUpdateValidateAuthority(directory, digest, armed, false); err != nil {
		return err
	}
	coordinator, err := observeAPKNativeProcess(ctx, armed.Coordinator.PID)
	if err != nil || coordinator != armed.Coordinator {
		return errors.New("RPM guard coordinator changed")
	}
	child, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return err
	}
	if child.ParentPID != coordinator.PID || child.Executable != coordinator.Executable {
		return errors.New("RPM guard child image is not the retained coordinator")
	}
	authorization, err := nativeRPMGuardPipe(3, false)
	if err != nil {
		return err
	}
	defer authorization.Close()
	readyPipe, err := nativeRPMGuardPipe(4, true)
	if err != nil {
		return err
	}
	defer readyPipe.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		return errors.New("RPM guard deadline is absent")
	}
	if err := errors.Join(authorization.SetReadDeadline(deadline), readyPipe.SetWriteDeadline(deadline)); err != nil {
		return err
	}
	installer := os.NewFile(5, "native-rpm-installer")
	archive := os.NewFile(6, "native-rpm-package")
	lockFile := os.NewFile(7, "native-rpm-lock")
	if installer == nil || archive == nil || lockFile == nil {
		return errors.New("RPM guard retained descriptors are absent")
	}
	defer func() { result = errors.Join(result, installer.Close(), archive.Close(), lockFile.Close()) }()
	if err := verifyNativeRPMGuardInstaller(installer); err != nil {
		return err
	}
	actual, err := historicalNativeFile(installer)
	if err != nil || actual != contract.Installer {
		return errors.New("RPM guard installer differs from approved runtime")
	}
	if err := verifySecurePackageForInstallation(archive, execution.RPMContract.Arguments[1], plan.Candidate.Artifact, 0); err != nil {
		return err
	}
	lockID, err := nativeRPMGuardLockIdentity(lockFile)
	if err != nil || lockID != contract.Lock {
		return errors.New("RPM guard native lock differs from review")
	}
	for _, fd := range []uintptr{installer.Fd(), archive.Fd(), lockFile.Fd()} {
		flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC != 0 {
			return errors.New("RPM native handoff descriptor would close at exec")
		}
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart, Start: 0, Len: 0}
	if err := unix.FcntlFlock(lockFile.Fd(), unix.F_SETLK, &lock); err != nil {
		return errors.Join(errors.New("RPM native transaction is already active"), err)
	}
	ready := nativeRPMGuardReady{"syswarden-rpm-guard-ready/v1", digest, child, lockID, hex.EncodeToString(nonce[:])}
	if err := writeNativeRPMGuardFrame(readyPipe, ready); err != nil {
		return err
	}
	if err := readyPipe.Close(); err != nil {
		return err
	}
	var approved nativeRPMGuardAuthorization
	if err := readNativeRPMGuardFrame(authorization, &approved); err != nil {
		return err
	}
	if approved.Schema != "syswarden-rpm-guard-authorization/v1" || approved.ExecutionSHA256 != digest || approved.ApprovalSHA256 != armed.ApprovalSHA256 || approved.Guard != ready || !validSHA256(approved.FreshProofSHA256) {
		return errors.New("RPM guard authorization does not match its one-use readiness")
	}
	// A saved file alone is never sufficient: this exact fresh child must also
	// receive its single authorization through the retained parent-only pipe.
	var receipt nativeRPMGuardAuthorization
	if _, err := nativeUpdateRead(directory, "native-rpm-authorized.json", &receipt); err != nil {
		return err
	}
	if receipt != approved {
		return errors.New("RPM live authorization differs from its bound receipt")
	}
	if err := nativeUpdateValidateAuthority(directory, digest, armed, false); err != nil {
		return err
	}
	current, err := observeAPKNativeProcess(ctx, coordinator.PID)
	if err != nil || current != coordinator {
		return errors.New("RPM coordinator vanished before native exec")
	}
	lockID, err = nativeRPMGuardLockIdentity(lockFile)
	if err != nil || lockID != ready.Lock {
		return errors.New("RPM native lock identity changed before exec")
	}
	actual, err = historicalNativeFile(installer)
	if err != nil || actual != contract.Installer {
		return errors.New("RPM installer changed before exec")
	}
	if err := verifySecurePackageForInstallation(archive, execution.RPMContract.Arguments[1], plan.Candidate.Artifact, 0); err != nil {
		return err
	}
	if err := authorization.Close(); err != nil {
		return err
	}
	// The installer and package are consumed through their held descriptors. The
	// lock remains at fd 7 across exec and native acquisition in this same PID.
	argv := []string{"/usr/bin/rpm", "--upgrade", "/proc/self/fd/6"}
	if !reflect.DeepEqual(contract.Environment, nativeRPMGuardEnvironment()) {
		return errors.New("RPM guard environment differs from approved startup")
	}
	if err := validateNativeRPMGuardWorkingDirectory(contract); err != nil {
		return err
	}
	if err := errors.Join(verifyNativeRPMGuardParent(originalParent), verifyNativeRPMGuardInstaller(installer)); err != nil {
		return err
	}
	return unix.Exec(fmt.Sprintf("/proc/self/fd/%d", installer.Fd()), argv, contract.Environment)
}

func validateNativeRPMGuardWorkingDirectory(contract *nativeRPMGuardContract) error {
	if contract == nil || contract.Startup == nil || contract.WorkingDirectory != "/" {
		return errors.New("RPM guard working directory is not bound")
	}
	name, err := os.Getwd()
	if err != nil || name != contract.WorkingDirectory {
		return errors.Join(errors.New("RPM guard working directory changed"), err)
	}
	info, err := os.Stat(".")
	if err != nil {
		return err
	}
	identity, err := nativeRPMQueryInfo(info, 0, 0, true)
	if err != nil || identity != contract.Startup.Parents["/"] {
		return errors.Join(errors.New("RPM guard working directory differs from retained root"), err)
	}
	return nil
}
