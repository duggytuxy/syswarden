//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"
)

func debInstallProcessArgs(pid int) ([]string, error) {
	root, err := os.OpenRoot("/proc/" + strconv.Itoa(pid))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	raw, err := readBoundedFirewallRemovalProcFile(root, "cmdline", 64<<10)
	if err != nil {
		return nil, err
	}
	return parseFirewallRemovalProcessArguments(raw)
}
func validDEBInstallPhaseArgs(args []string, script, phase string) bool {
	if len(args) < 3 || args[0] != "/bin/sh" || args[1] != script {
		return false
	}
	if phase == "preinst" {
		return slices.Equal(args[2:], []string{"install"})
	}
	return phase == "postinst" && (slices.Equal(args[2:], []string{"configure"}) || slices.Equal(args[2:], []string{"configure", ""}))
}
func debInstallMsg(conn *net.UnixConn, phase string) (int, error) {
	raw := make([]byte, 64)
	oob := make([]byte, unix.CmsgSpace(unix.SizeofUcred)+unix.CmsgSpace(32*4))
	n, noob, flags, _, err := conn.ReadMsgUnix(raw, oob)
	if err != nil {
		return 0, err
	}
	messages, err := unix.ParseSocketControlMessage(oob[:noob])
	if err != nil {
		return 0, err
	}
	var creds *unix.Ucred
	for _, m := range messages {
		if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_RIGHTS {
			fds, err := unix.ParseUnixRights(&m)
			if err != nil {
				return 0, err
			}
			for _, fd := range fds {
				_ = unix.Close(fd)
			}
		} else if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_CREDENTIALS {
			creds, err = unix.ParseUnixCredentials(&m)
			if err != nil {
				return 0, err
			}
		}
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || len(messages) != 1 || creds == nil || creds.Uid != 0 || creds.Gid != 0 || creds.Pid <= 1 || string(raw[:n]) != phase+"\n" {
		return 0, errors.New("Debian installation phase lacks the original root shell credential")
	}
	return int(creds.Pid), nil
}

func attestDEBInstallShell(ctx context.Context, pid, managerPID int, phase, name string, a nativeUpdateArchive) (apkNativeProcess, debFinishFile, error) {
	var shell apkNativeProcess
	var empty debFinishFile
	shell, err := observeAPKNativeProcess(ctx, pid)
	if err != nil {
		return shell, empty, err
	}
	bin, err := os.Stat("/bin/sh")
	if err != nil || shell.ParentPID != managerPID || shell.Executable.Identity != apkTransitionStat(bin.Sys().(*syscall.Stat_t)) {
		return shell, empty, errors.Join(errors.New("Debian maintainer shell is not the original manager's direct child"), err)
	}
	script := "/var/lib/dpkg/info/" + name + "." + phase
	if phase == "preinst" {
		script = "/var/lib/dpkg/tmp.ci/preinst"
	}
	args, err := debInstallProcessArgs(pid)
	if err != nil || !validDEBInstallPhaseArgs(args, script, phase) {
		return shell, empty, errors.Join(errors.New("Debian maintainer script is not a fresh package install"), err)
	}
	par, err := openCanonicalQualificationDirectory(filepath.Dir(script), "Debian maintainer control")
	if err != nil {
		return shell, empty, err
	}
	defer par.Close()
	file, err := par.OpenFile(filepath.Base(script), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return shell, empty, err
	}
	defer file.Close()
	obj, err := inspectDEBFinishFile(file, 0755, maximumAPKExecutionHelperBytes)
	if err != nil {
		return shell, empty, err
	}
	attested := false
	for _, s := range a.Scripts {
		if s.Name == phase && s.Size == obj.Bytes && s.SHA256 == obj.SHA256 {
			attested = true
		}
	}
	if !attested {
		return shell, empty, errors.New("Debian maintainer script differs from its signed archive")
	}
	st, err := file.Stat()
	if err != nil {
		return shell, empty, err
	}
	fds := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(fds)
	if err != nil || len(entries) > 1024 {
		return shell, empty, errors.Join(errors.New("Debian maintainer shell descriptor inventory unavailable"), err)
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil || fd < 3 {
			continue
		}
		held, err := os.Stat(filepath.Join(fds, entry.Name()))
		if err == nil && os.SameFile(held, st) {
			return shell, obj, nil
		}
	}
	return shell, empty, errors.New("Debian maintainer shell does not hold the original signed script")
}

func recordDEBInstallPhase(ctx context.Context, dir *pinnedServiceDirectory, db *debFinishBackend, i debInstallIntent, a nativeUpdateArchive, phase string, managerPID, shellPID int) error {
	if err := db.attestManagerLock(managerPID); err != nil {
		return err
	}
	native, err := observeAPKNativeProcess(ctx, managerPID)
	if err != nil {
		return err
	}
	dpkg, err := os.Stat("/usr/bin/dpkg")
	if err != nil || native.ParentPID != i.Coordinator.PID || native.Executable.Identity != apkTransitionStat(dpkg.Sys().(*syscall.Stat_t)) {
		return errors.Join(errors.New("Debian manager ancestor or executable differs"), err)
	}
	args, err := debInstallProcessArgs(managerPID)
	if err != nil || !slices.Equal(args, debInstallArgs(i)) {
		return errors.Join(errors.New("Debian manager did not dispatch the admitted archive"), err)
	}
	self, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || self != i.Coordinator {
		return errors.Join(errors.New("Debian original external installer changed"), err)
	}
	shell, script, err := attestDEBInstallShell(ctx, shellPID, managerPID, phase, i.Package, a)
	if err != nil {
		return err
	}
	raw, err := apkExecutionJSON(i)
	if err != nil {
		return err
	}
	p := debInstallPhase{Intent: apkTransitionDigest(raw), Manager: native, Shell: shell, Script: script}
	if phase == "preinst" {
		if err := debInstallRegistration(ctx, i.Package, phase, a.identity.version); err != nil {
			return err
		}
		original, err := captureDEBInstallObjects(ctx, a, i.Package, true)
		if err != nil || !maps.Equal(original, i.Shared) {
			return errors.Join(errors.New("Debian preinstall found changed original paths"), err)
		}
	} else {
		var prev debInstallPhase
		pre, err := nativeUpdateRead(dir, "preinst.json", &prev)
		if err != nil || prev.Manager != native || prev.Intent != p.Intent {
			return errors.Join(errors.New("Debian postinstall lacks its original preinstall"), err)
		}
		p.Preinstall = apkTransitionDigest(pre)
		if err = debInstallRegistration(ctx, i.Package, phase, a.identity.version); err != nil {
			return err
		}
		p.Objects, err = captureDEBInstallObjects(ctx, a, i.Package, false)
		if err != nil {
			return err
		}
	}
	check, err := observeAPKNativeProcess(ctx, shellPID)
	if err != nil || check != shell {
		return errors.Join(errors.New("Debian maintainer shell changed during enrollment"), err)
	}
	if err = db.attestManagerLock(managerPID); err != nil {
		return err
	}
	return nativeUpdateWrite(dir, phase+".json", p)
}

func runDEBInstallWitness(ctx context.Context, cmd *exec.Cmd, dir *pinnedServiceDirectory, db *debFinishBackend, i debInstallIntent, a nativeUpdateArchive) error {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	parent := os.NewFile(uintptr(fds[0]), "Debian origin monitor")
	defer parent.Close()
	child := os.NewFile(uintptr(fds[1]), "Debian maintainer witness")
	defer child.Close()
	for _, option := range []int{unix.SO_RCVTIMEO, unix.SO_SNDTIMEO} {
		if err = unix.SetsockoptTimeval(fds[1], unix.SOL_SOCKET, option, &unix.Timeval{Sec: 120}); err != nil {
			return err
		}
	}
	if err = unix.SetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
		return err
	}
	socket, err := net.FileConn(parent)
	if err != nil {
		return err
	}
	defer socket.Close()
	conn, ok := socket.(*net.UnixConn)
	if !ok {
		return errors.New("Debian witness is not a Unix socket")
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return errors.New("Debian enrollment requires a bounded context")
	}
	if err = conn.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	cmd.ExtraFiles = []*os.File{child}
	if err = cmd.Start(); err != nil {
		return err
	}
	_ = child.Close()
	var witnessErr error
	for _, phase := range []string{"preinst", "postinst"} {
		pid, err := debInstallMsg(conn, phase)
		if err == nil {
			err = recordDEBInstallPhase(ctx, dir, db, i, a, phase, cmd.Process.Pid, pid)
		}
		if err == nil {
			_, err = conn.Write([]byte{'\n'})
		}
		if err != nil {
			witnessErr = err
			break
		}
	}
	// Closing both parent copies lets a refused shell observe EOF before we wait.
	_ = conn.Close()
	_ = parent.Close()
	return errors.Join(witnessErr, cmd.Wait())
}
