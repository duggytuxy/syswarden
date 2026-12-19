//go:build linux && amd64

// Package wazuhagent admits a separate, offline, first installation of the
// endpoint agent. It has no manager, registration, service or removal actions.
package wazuhagent

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	staging       = "/root/syswarden-wazuh-5.0.0"
	nativeVersion = "5.0.0-1"
	vendor        = "https://packages.wazuh.com/production/5.x/"
	seals         = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
)

// Verify both vendor signatures independently before changing this inventory.
// Pin the whole file, not just package metadata supplied by an operator.
type artifact struct {
	Filename     string
	Source       string
	Architecture string
	Bytes        int64
	SHA512       string
}

func approved(family string) (artifact, error) {
	switch family {
	case "deb":
		const name = "wazuh-agent_5.0.0_amd64.deb"
		return artifact{name, vendor + "apt/pool/main/w/wazuh-agent/" + name, "amd64", 15922628,
			"9f7b3fd1362716d474c49b469dbf30eede2989bd63449668a719a6a124d4718fb9303b0a21df7e5b9b4e96610b7a756fc7dbde71b64a6a695de2e205d74cb2c6"}, nil
	case "rpm":
		const name = "wazuh-agent-5.0.0.x86_64.rpm"
		return artifact{name, vendor + "yum/" + name, "x86_64", 13332741,
			"75b7cdee0136d044cf66081119de4b2088798342c4c366fe252834409424c4086258e7b46a7270741017706392f899a6e7e25891487c334f2a1f09ee7d6a18f4"}, nil
	}
	return artifact{}, errors.New("no reviewed Wazuh 5 package for this platform")
}

func privateFile(f *os.File, uid uint32, size int64) bool {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || (info.Mode() != 0600 && info.Mode() != 0400) || info.Size() != size {
		return false
	}
	id, ok := info.Sys().(*syscall.Stat_t)
	return ok && id.Uid == uid && id.Nlink == 1
}

func openStage() (*os.File, error) {
	if os.Geteuid() != 0 || !(hostProbe{lstat: unix.Lstat}).trusted("/root", unix.S_IFDIR) {
		return nil, errors.New("a trusted administrator staging parent is required")
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, staging, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if errors.Is(err, unix.ENOENT) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, errors.New("prepare the private Wazuh 5 package directory before review")
	}
	f := os.NewFile(uintptr(fd), staging)
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Uid != 0 || info.Mode != unix.S_IFDIR|0700 {
		_ = f.Close()
		return nil, errors.New("Wazuh package directory requires root ownership and mode 0700")
	}
	return f, nil
}

// Copy from a single private descriptor to an anonymous immutable object.
// The native tool only receives this object. It never reopens the input path.
func snapshot(dir *os.File, a artifact, uid uint32) (*os.File, error) {
	invalid := errors.New("expected the exact reviewed Wazuh archive, privately staged with mode 0400 or 0600")
	fd, err := unix.Openat2(int(dir.Fd()), a.Filename, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, invalid
	}
	src := os.NewFile(uintptr(fd), "wazuh-input")
	defer func() { _ = src.Close() }()
	if !privateFile(src, uid, a.Bytes) {
		return nil, invalid
	}
	mem, err := unix.MemfdCreate("wazuh-agent", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, errors.New("immutable package storage is unavailable")
	}
	f := os.NewFile(uintptr(mem), a.Filename)
	hash := sha512.New()
	n, copyErr := io.Copy(io.MultiWriter(f, hash), io.LimitReader(src, a.Bytes+1))
	if copyErr != nil || n != a.Bytes || hex.EncodeToString(hash.Sum(nil)) != a.SHA512 || !privateFile(src, uid, a.Bytes) {
		_ = f.Close()
		return nil, invalid
	}
	_, sealErr := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, seals)
	if sealErr != nil || !sealed(f) {
		_ = f.Close()
		return nil, errors.New("cannot seal verified Wazuh package")
	}
	return f, nil
}

func sealed(f *os.File) bool {
	if f == nil {
		return false
	}
	v, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if err != nil || v&seals != seals {
		return false
	}
	_, err = f.Seek(0, io.SeekStart)
	return err == nil
}
