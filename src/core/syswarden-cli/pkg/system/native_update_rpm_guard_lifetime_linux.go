//go:build linux

package system

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux ties Pdeathsig to the thread that creates the child. Keep that thread
// alive until the owner has reaped its exact child and joined its callbacks.
// The child must also set the signal on its locked final exec thread: a Go
// goroutine can otherwise move to a thread whose parent-death setting is zero.
func startNativeRPMGuardChild(command *exec.Cmd) (func(), error) {
	if command == nil || command.Process != nil || command.SysProcAttr != nil {
		return nil, errors.New("RPM guard child needs an unused owned command")
	}
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	started := make(chan error, 1)
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(done)
		err := command.Start()
		started <- err
		if err == nil {
			<-release
		}
	}()
	if err := <-started; err != nil {
		<-done
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			close(release)
			<-done
		})
	}, nil
}

// The caller holds its OS thread until returning or exec. Checking the parent
// after prctl closes the race where the coordinator exited before registration.
func bindNativeRPMGuardParent(parent int) error {
	if parent <= 1 {
		return errors.New("RPM guard original parent is absent")
	}
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0, 0, 0); err != nil {
		return err
	}
	return verifyNativeRPMGuardParent(parent)
}

func verifyNativeRPMGuardParent(parent int) error {
	var signal int32
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, unix.PR_GET_PDEATHSIG, uintptr(unsafe.Pointer(&signal)), 0, 0, 0, 0) // #nosec G103 -- The immediate Syscall6 pointer argument pins this Linux int32 until the synchronous kernel write completes.
	if errno != 0 {
		return errors.Join(errors.New("RPM guard parent-death protection is unavailable"), errno)
	}
	if signal != int32(syscall.SIGKILL) || parent <= 1 || os.Getppid() != parent {
		return errors.New("RPM guard parent-death protection changed")
	}
	return nil
}

// A privilege-changing exec can clear the parent-death signal. Refuse those
// installer attributes on the held descriptor before starting and before exec.
func verifyNativeRPMGuardInstaller(file *os.File) error {
	if file == nil {
		return errors.New("RPM guard installer descriptor is absent")
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return errors.New("RPM guard installer has privilege-changing mode bits")
	}
	_, err = unix.Fgetxattr(int(file.Fd()), "security.capability", nil)
	if !errors.Is(err, unix.ENODATA) {
		return errors.Join(errors.New("RPM guard installer capability absence is unproven"), err)
	}
	return nil
}
