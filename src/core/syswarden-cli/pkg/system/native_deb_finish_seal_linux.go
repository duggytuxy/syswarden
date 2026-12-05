//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

type debFinishSeal struct {
	Ticket         debFinishFile          `json:"ticket"`
	Checkpoint     debFinishCheckpoint    `json:"prerm_checkpoint"`
	Directories    debTerminalDirectories `json:"directories"`
	IntentSHA256   string                 `json:"intent_sha256"`
	Barrier        debFinishFile          `json:"barrier"`
	StateDirectory debFinishGeneration    `json:"state_directory"`
	StateParent    debFinishGeneration    `json:"state_parent"`
	Prerm          debFinishFile          `json:"prerm"`
	RetainedPrerm  debFinishFile          `json:"retained_prerm"`
}

// Public package names are absolute and must resolve without traversing any
// symlink. The callers then bind the open inode and its bytes to their seal.
func openDEBFinishOriginal(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("invalid Debian original file path")
	}
	flags := &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, flags)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func debFinishNamedFile(path string, mode os.FileMode, max int64) (debFinishFile, error) {
	var empty debFinishFile
	f, err := openDEBFinishOriginal(path)
	if err != nil {
		return empty, err
	}
	defer f.Close()
	proof, err := inspectDEBFinishFile(f, mode, max)
	if err != nil {
		return empty, err
	}
	named, err := os.Lstat(path)
	if err != nil {
		return empty, err
	}
	actual, err := f.Stat()
	if err != nil || !os.SameFile(actual, named) {
		return empty, errors.Join(errors.New("Debian removal file no longer names the pinned generation"), err)
	}
	return proof, nil
}

func debFinishAuthenticateHelper(i debFinishIntent, selfRequired bool) error {
	path := filepath.Join(debFinishRoot, debFinishHelper)
	helper, err := openDEBFinishOriginal(path)
	if err != nil {
		return err
	}
	defer helper.Close()
	observed, err := inspectDEBFinishFile(helper, 0500, maximumAPKExecutionHelperBytes)
	if err != nil || observed != i.Helper {
		return errors.Join(errors.New("original Debian retained executable changed"), err)
	}
	buf := make([]byte, 65)
	n, err := unix.Fgetxattr(int(helper.Fd()), debFinishNonceAttribute, buf)
	if err != nil || n != len(i.Nonce) || !bytes.Equal(buf[:n], []byte(i.Nonce)) {
		return errors.Join(errors.New("Debian finisher enrollment identity changed"), err)
	}
	named, err := os.Lstat(path)
	if err != nil {
		return err
	}
	held, err := helper.Stat()
	if err != nil || !os.SameFile(held, named) {
		return errors.Join(errors.New("original Debian helper name changed"), err)
	}
	if selfRequired {
		running, err := os.Stat("/proc/self/exe")
		if err != nil || !os.SameFile(held, running) {
			return errors.Join(errors.New("only the retained original Debian finisher can read this transaction"), err)
		}
	}
	return nil
}

func debFinishAuthenticatePrerm(ctx context.Context, i debFinishIntent, shell apkNativeProcess) (debFinishFile, error) {
	var empty debFinishFile
	if os.Getenv("DPKG_MAINTSCRIPT_NAME") != "prerm" || os.Getenv("DPKG_MAINTSCRIPT_PACKAGE") != i.Package || os.Getenv("DPKG_MAINTSCRIPT_ARCH") != "amd64" {
		return empty, errors.New("Debian removal sealing requires its original native maintainer script")
	}
	parent := os.Getppid()
	if shell.PID != parent || shell.ParentPID != i.Manager.PID {
		return empty, errors.New("Debian maintainer has no original dpkg parent")
	}
	trusted, err := os.Stat("/bin/sh")
	if err != nil || shell.Executable.Identity != apkTransitionStat(trusted.Sys().(*syscall.Stat_t)) {
		return empty, errors.Join(errors.New("Debian removal seal is outside its original maintainer shell"), err)
	}
	proc, err := os.OpenRoot("/proc/" + strconv.Itoa(parent))
	if err != nil {
		return empty, err
	}
	defer proc.Close()
	argv, err := readBoundedFirewallRemovalProcFile(proc, "cmdline", 8192)
	if err != nil {
		return empty, err
	}
	args, err := parseFirewallRemovalProcessArguments(argv)
	if err != nil || len(args) != 3 || args[2] != "remove" {
		return empty, errors.Join(errors.New("unexpected Debian pre-removal callback arguments"), err)
	}
	script := filepath.Join("/var/lib/dpkg/info", i.Package+".prerm")
	if args[1] != script {
		return empty, errors.New("Debian pre-removal callback path is not the enrolled package")
	}
	proof, err := debFinishNamedFile(script, 0755, 1<<20)
	if err != nil || proof != i.Origin.InstalledPrerm || proof.SHA256 != i.Origin.PrermSHA256 {
		return empty, errors.Join(errors.New("Debian native prerm differs from its signed control member"), err)
	}
	directory, err := proc.Open("fd")
	if err != nil {
		return empty, err
	}
	defer directory.Close()
	names, err := directory.Readdirnames(1025)
	if err != nil && !errors.Is(err, io.EOF) || len(names) > 1024 {
		return empty, errors.Join(errors.New("Debian maintainer descriptor inventory is incomplete"), err)
	}
	found := false
	for _, n := range names {
		if _, err := strconv.ParseUint(n, 10, 32); err != nil {
			return empty, err
		}
		link, err := proc.Readlink("fd/" + n)
		if err != nil {
			return empty, err
		}
		if link != script {
			continue
		}
		f, err := os.Open(fmt.Sprintf("/proc/%d/fd/%s", parent, n))
		if err != nil {
			return empty, err
		}
		now, readErr := inspectDEBFinishFile(f, 0755, 1<<20)
		if err := errors.Join(readErr, f.Close()); err != nil || now != proof {
			return empty, errors.Join(errors.New("original Debian interpreter descriptor changed"), err)
		}
		found = true
	}
	if !found {
		return empty, errors.New("Debian interpreter does not retain its enrolled script descriptor")
	}
	again, err := observeAPKNativeProcess(ctx, parent)
	if err != nil || again != shell {
		return empty, errors.Join(errors.New("Debian interpreter changed during observation"), err)
	}
	return proof, nil
}

func debFinishObserveBarrier() (debFinishFile, debFinishGeneration, debFinishGeneration, error) {
	var f debFinishFile
	var d, p debFinishGeneration
	path := filepath.Dir(RemovalTombstonePath)
	state, err := openExistingRemovalStateDirectory(path, 0, 0)
	if err != nil {
		return f, d, p, err
	}
	defer state.close()
	parent, err := openExistingPinnedServiceDirectory(filepath.Dir(path))
	if err != nil {
		return f, d, p, err
	}
	defer parent.close()
	if _, err := attestRemovalTombstone(state, 0, 0); err != nil {
		return f, d, p, err
	}
	f, err = debFinishNamedFile(RemovalTombstonePath, 0600, int64(len(RemovalTombstoneRecord)))
	if err != nil {
		return f, d, p, err
	}
	if f.SHA256 != apkTransitionDigest([]byte(RemovalTombstoneRecord)) {
		return f, d, p, errors.New("Debian removal barrier contents are not original")
	}
	entries, err := readBoundedRemovalDirectory(state)
	if err != nil || len(entries) != 1 || entries[0].Name() != removalTombstoneName {
		return f, d, p, errors.Join(errors.New("Debian product state is not quiescent"), err)
	}
	d, err = debFinishFileGeneration(state.file)
	if err != nil {
		return f, d, p, err
	}
	p, err = debFinishFileGeneration(parent.file)
	return f, d, p, err
}

// SealNativeDEBRemoval runs as the last successful step of the original prerm,
// while the exact dpkg process still owns the native backend write lock.
func SealNativeDEBRemoval(ctx context.Context) error {
	if ctx == nil || os.Geteuid() != 0 || os.Getegid() != 0 {
		return errors.New("Debian removal sealing requires its native root transaction")
	}
	dir, err := debFinishRootAt(debFinishRoot, false)
	if err != nil {
		return err
	}
	defer dir.close()
	i, raw, err := readDEBFinishIntent(dir)
	if err != nil {
		return err
	}
	b, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return err
	}
	defer b.close()
	prerm, err := authenticateDebNativePrerm(ctx, b, i, raw)
	if err != nil {
		return err
	}
	if err = debFinishAuthenticateHelper(i, false); err != nil {
		return err
	}
	script := prerm.script
	originalBarrier, err := prerm.barrier(dir, false)
	if err != nil {
		return err
	}
	prior, err := observeDEBFinishCheckpoint(b, i.Package)
	if err != nil || prior.Inventory != i.Checkpoint.Inventory {
		return errors.Join(errors.New("Debian status inventory changed between admission and prerm"), err)
	}
	barrier, state, parent, err := debFinishObserveBarrier()
	if err != nil {
		return err
	}
	if originalBarrier.Barrier != barrier || originalBarrier.State != state || originalBarrier.Parent != parent {
		return errors.New("preserve changed Debian removal barrier before sealing")
	}
	file, err := openDEBFinishOriginal(filepath.Join("/var/lib/dpkg/info", i.Package+".prerm"))
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := inspectDEBFinishFile(file, 0755, 1<<20)
	if err != nil || opened != script {
		return errors.Join(errors.New("Debian source prerm was replaced before retention"), err)
	}
	copy, err := publishDEBFinishProgram(dir, file, script, i.Nonce, "terminal-prerm", 0400)
	if err != nil {
		return err
	}
	dirs, err := captureDebianRemovalTerminalDirectories()
	if err != nil {
		return err
	}
	ticket, _ := debFinishTicket(i)
	ticketID, err := debFinishNamedFile(filepath.Join(debFinishRoot, ticket), 0600, 128)
	if err != nil {
		return err
	}
	seal := debFinishSeal{ticketID, prior, dirs, apkTransitionDigest(raw), barrier, state, parent, script, copy}
	wire, err := apkExecutionJSON(seal)
	if err != nil {
		return err
	}
	if err := b.attestManagerLock(i.Manager.PID); err != nil {
		return err
	}
	if err := writeAPKHookDirectoryRecord(dir, "sealed.json", wire); err != nil {
		return err
	}
	return debFinishCommitment(dir, "seal", wire, true)
}
