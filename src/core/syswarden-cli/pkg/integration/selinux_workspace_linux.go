//go:build linux

package integration

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

var errSELinuxWorkspaceChanged = errors.New("private SELinux workspace identity or contents changed")

type selinuxWorkspaceEntry struct {
	parent, fd int
	name       string
	parentName string
	directory  bool
}

func (entry selinuxWorkspaceEntry) attest(parent int, name string) error {
	var held, named unix.Stat_t
	if err := unix.Fstat(entry.fd, &held); err != nil {
		return err
	}
	if err := unix.Fstatat(parent, name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return errors.Join(errSELinuxWorkspaceChanged, err)
	}
	valid := held.Mode&unix.S_IFMT == unix.S_IFREG && held.Nlink == 1
	if entry.directory {
		valid = held.Mode == unix.S_IFDIR|0700
	}
	if !valid || held.Dev != named.Dev || held.Ino != named.Ino || int64(held.Uid) != int64(os.Geteuid()) || int64(held.Gid) != int64(os.Getegid()) {
		return errSELinuxWorkspaceChanged
	}
	return nil
}

type selinuxPolicyWorkspace struct {
	path    string
	root    selinuxWorkspaceEntry
	outputs []selinuxWorkspaceEntry
}

func withPrivateSELinuxPolicyWorkspace(parent string, action func(*selinuxPolicyWorkspace) error) (operationErr, cleanupErr error) {
	if parent == "" {
		parent = os.TempDir()
	}
	parentFD, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open SELinux workspace parent: %w", err), nil
	}
	defer unix.Close(parentFD)
	name := "syswarden-rsyslog-" + rand.Text()
	if err := unix.Mkdirat(parentFD, name, 0700); err != nil {
		return fmt.Errorf("create private SELinux workspace: %w", err), nil
	}
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open created SELinux workspace: %w", err), nil
	}
	defer unix.Close(fd)
	w := &selinuxPolicyWorkspace{
		path: filepath.Join(parent, name),
		root: selinuxWorkspaceEntry{parent: parentFD, fd: fd, name: name, directory: true},
	}
	defer func() {
		if err := w.clean(); err != nil {
			cleanupErr = fmt.Errorf("clean private SELinux workspace: %w", err)
		}
		for _, entry := range w.outputs {
			_ = unix.Close(entry.fd)
		}
	}()
	if err := w.root.attest(unix.AT_FDCWD, w.path); err != nil {
		return err, nil
	}
	sourceFD, err := unix.Openat(fd, rsyslogSELinuxModuleName+".te",
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return fmt.Errorf("create SELinux policy source: %w", err), nil
	}
	source := os.NewFile(uintptr(sourceFD), rsyslogSELinuxModuleName+".te")
	heldFD, err := unix.FcntlInt(source.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return errors.Join(err, source.Close()), nil
	}
	w.outputs = append(w.outputs, selinuxWorkspaceEntry{parent: fd, fd: heldFD, name: rsyslogSELinuxModuleName + ".te"})
	_, writeErr := io.WriteString(source, rsyslogSELinuxPolicy)
	if err := errors.Join(writeErr, source.Close()); err != nil {
		return fmt.Errorf("write SELinux policy source: %w", err), nil
	}
	return action(w), nil
}

func (w *selinuxPolicyWorkspace) holdOutput(parent selinuxWorkspaceEntry, name string, directory bool) error {
	flags := unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if directory {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat(parent.fd, name, flags, 0)
	if err != nil {
		return err
	}
	entry := selinuxWorkspaceEntry{parent: parent.fd, parentName: parent.name, fd: fd, name: name, directory: directory}
	if err := entry.attest(parent.fd, name); err != nil {
		_ = unix.Close(fd)
		return err
	}
	w.outputs = append(w.outputs, entry)
	return nil
}

func (w *selinuxPolicyWorkspace) mkdirExtraction(path string, mode os.FileMode) error {
	name := filepath.Base(path)
	if path != filepath.Join(w.path, name) || mode != 0700 || (name != "baseline" && name != "installed" && name != "rollback-current") {
		return errSELinuxWorkspaceChanged
	}
	if err := w.root.attest(unix.AT_FDCWD, w.path); err != nil {
		return err
	}
	if err := unix.Mkdirat(w.root.fd, name, 0700); err != nil {
		return err
	}
	return w.holdOutput(w.root, name, true)
}

// Capture each tool's final output before the next policy operation. Compilers
// may freely create and rename their own temporary files during the command.
func (w *selinuxPolicyWorkspace) commandRunner(run selinuxModuleCommandRunner) selinuxModuleCommandRunner {
	return func(path, tool string, args ...string) ([]byte, error) {
		if err := w.root.attest(unix.AT_FDCWD, w.path); err != nil {
			return nil, err
		}
		directory := w.root
		output := ""
		switch {
		case path != w.path:
			for _, entry := range w.outputs {
				if entry.directory && filepath.Join(w.path, entry.name) == path {
					directory = entry
					break
				}
			}
			if directory.fd == w.root.fd || tool != trustedSemodulePath {
				return nil, errSELinuxWorkspaceChanged
			}
			output = rsyslogSELinuxModuleName + ".pp"
		case tool == trustedCheckmodulePath:
			output = rsyslogSELinuxModuleName + ".mod"
		case tool == trustedSemodulePackagePath:
			output = rsyslogSELinuxModuleName + ".pp"
		}
		if err := directory.attest(unix.AT_FDCWD, path); err != nil {
			return nil, err
		}
		if output != "" {
			var named unix.Stat_t
			if err := unix.Fstatat(directory.fd, output, &named, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
				return nil, errors.Join(errSELinuxWorkspaceChanged, err)
			}
		}
		data, commandErr := run(path, tool, args...)
		if output == "" {
			return data, commandErr
		}
		err := w.holdOutput(directory, output, false)
		if commandErr != nil && errors.Is(err, unix.ENOENT) {
			return data, commandErr
		}
		return data, errors.Join(commandErr, err)
	}
}

func (w *selinuxPolicyWorkspace) clean() error {
	if err := w.root.attest(unix.AT_FDCWD, w.path); err != nil {
		return err
	}
	// Recheck every name before changing any. Their held FDs prevent inode
	// reuse even if an output or extraction directory was removed and recreated.
	for _, entry := range w.outputs {
		if err := entry.attest(entry.parent, entry.name); err != nil {
			return err
		}
	}
	captured := ".syswarden-rsyslog-close-" + rand.Text()
	parent, name := w.root.parent, w.root.name
	if err := unix.Renameat2(parent, name, parent, captured, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	err := w.root.attest(parent, captured)
	for n := len(w.outputs) - 1; n >= 0 && err == nil; n-- {
		entry := w.outputs[n]
		if err = w.root.attest(parent, captured); err != nil {
			break
		}
		if entry.parent != w.root.fd {
			extraction := selinuxWorkspaceEntry{fd: entry.parent, directory: true}
			if err = extraction.attest(w.root.fd, entry.parentName); err != nil {
				break
			}
		}
		if err = entry.attest(entry.parent, entry.name); err != nil {
			break
		}
		flags := 0
		if entry.directory {
			flags = unix.AT_REMOVEDIR
		}
		err = unix.Unlinkat(entry.parent, entry.name, flags)
	}
	if err == nil {
		err = w.root.attest(parent, captured)
	}
	if err == nil {
		err = unix.Unlinkat(parent, captured, unix.AT_REMOVEDIR)
	}
	if err != nil {
		return errors.Join(err, unix.Renameat2(parent, captured, parent, name, unix.RENAME_NOREPLACE))
	}
	return nil
}
