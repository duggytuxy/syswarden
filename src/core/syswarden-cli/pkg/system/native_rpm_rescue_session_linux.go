//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const rpmRescuePort = "org.syswarden.rpm-rescue.1"
const rpmRescueSessionProtocol = "syswarden-local-rpm-rescue-session/v1"

var errRPMRescuePortAbsent = errors.New("RPM rescue controller port is absent")

// Open the kernel-registered virtio port on the rescue kernel's devtmpfs.
// A missing port permits read-only review without a controller session.
func openRPMRescueSessionPort() (*os.File, error) {
	const path = "/dev/virtio-ports/" + rpmRescuePort
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, errRPMRescuePortAbsent
	} else if err != nil {
		return nil, err
	}
	node, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	if filepath.Dir(node) != "/dev" || !strings.HasPrefix(filepath.Base(node), "vport") {
		return nil, errors.New("RPM rescue session requires a virtio port device")
	}
	fd, err := unix.Open(node, unix.O_RDWR|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), node)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Uid != 0 || st.Mode&0022 != 0 {
		return nil, errors.Join(errors.New("RPM rescue control device is unprotected"), err, f.Close())
	}
	if err := verifyRPMRescuePortName(st.Rdev); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func verifyRPMRescuePortName(device uint64) (result error) {
	sysfs, err := os.Open("/sys")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, sysfs.Close()) }()
	// The kernel's dev/char entry is a relative symlink into its device tree.
	// Resolve it on the same sysfs mount and attest the actual opened attribute.
	path := fmt.Sprintf("dev/char/%d:%d/name", unix.Major(device), unix.Minor(device))
	fd, err := unix.Openat2(int(sysfs.Fd()), path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return err
	}
	attribute := os.NewFile(uintptr(fd), path)
	defer func() { result = errors.Join(result, attribute.Close()) }()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil || fs.Type != unix.SYSFS_MAGIC {
		return errors.Join(errors.New("RPM rescue control attribute is outside kernel sysfs"), err)
	}
	name, err := io.ReadAll(io.LimitReader(attribute, int64(len(rpmRescuePort)+2)))
	if err != nil || string(name) != rpmRescuePort+"\n" {
		return errors.Join(errors.New("RPM rescue control device lacks its kernel identity"), err)
	}
	return nil
}

func rpmRescueChallenge(stage string, machine rpmRescueMachine, scope rpmRescueNative, approval string) ([]byte, error) {
	return rpmRescueWireChallenge(rpmRescueSessionProtocol, stage, machine, scope, approval, nil)
}

func rpmRescueWireChallenge(protocol, stage string, machine rpmRescueMachine, scope rpmRescueNative, approval string, receipt []string) ([]byte, error) {
	if strings.ContainsAny(stage, ":\n") || stage == "" {
		return nil, errors.New("invalid RPM rescue session stage")
	}
	if approval == "" {
		approval = strings.Repeat("0", 64)
	}
	values := []string{machine.MachineSHA256, machine.RootFilesystemSHA256, machine.BootSHA256,
		scope.Source.Artifact.SHA256, scope.Candidate.Artifact.SHA256, approval}
	values = append(values, receipt...)
	if scope.RepairAuthoritySHA256 != "" {
		if scope.Source != scope.Candidate || !validSHA256(scope.RepairAuthoritySHA256) {
			return nil, errors.New("invalid exact RPM repair controller binding")
		}
		switch protocol {
		case rpmRescueSessionProtocol:
			protocol = "syswarden-local-rpm-repair-session/v1"
		case rpmRescueReturnProtocol:
			protocol = "syswarden-local-rpm-repair-return/v1"
		default:
			return nil, errors.New("unknown exact RPM repair challenge")
		}
		values = append(values, scope.RepairAuthoritySHA256)
	}
	for _, digest := range values {
		if !validSHA256(digest) {
			return nil, errors.New("RPM rescue control request has an incomplete binding")
		}
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	fields := append([]string{protocol, stage}, values...)
	fields = append(fields, hex.EncodeToString(nonce[:]))
	return []byte(strings.Join(fields, ":") + "\n"), nil
}

func verifyRPMRescueSessionResponse(challenge, response []byte, expected string) (string, error) {
	if len(response) != 194 || response[64] != ' ' || response[193] != '\n' {
		return "", errors.New("RPM rescue controller supplied an invalid session response")
	}
	key, keyErr := hex.DecodeString(string(response[:64]))
	signature, sigErr := hex.DecodeString(string(response[65:193]))
	if keyErr != nil || sigErr != nil || !bytes.Equal(bytes.ToLower(response), response) || !ed25519.Verify(key, challenge, signature) {
		return "", errors.New("RPM rescue controller could not authenticate the live storage challenge")
	}
	digest := apkTransitionDigest(key)
	if expected != "" && digest != expected {
		return "", errors.New("RPM rescue controller differs from the ordinary session")
	}
	return digest, nil
}

func exchangeRPMRescueSession(ctx context.Context, port *os.File, stage string, machine rpmRescueMachine, native rpmRescueNative, approval, expected string) (string, error) {
	request, err := rpmRescueChallenge(stage, machine, native, approval)
	if err != nil {
		return "", err
	}
	return exchangeRPMRescueSessionWire(ctx, port, request, expected, nil)
}

const rpmRescueReturnProtocol = "syswarden-local-rpm-rescue-return/v1"

type rpmRescueReturnBinding struct {
	Execution      string
	Pending        string
	ColdProtection string
}

func (b rpmRescueReturnBinding) challenge(stage string, machine rpmRescueMachine, native rpmRescueNative, scope string) ([]byte, error) {
	if (stage != "pending" && stage != "return") || !validSHA256(scope) {
		return nil, errors.New("incomplete stopped RPM return binding")
	}
	return rpmRescueWireChallenge(rpmRescueReturnProtocol, stage, machine, native, scope, []string{b.Execution, b.Pending, b.ColdProtection})
}

func exchangeRPMRescueSessionWire(ctx context.Context, port *os.File, request []byte, expected string, proof *rpmRescueSignedReturn) (string, error) {
	deadline := time.Now().Add(4 * time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	descriptor := port.Fd()
	if descriptor > math.MaxInt32 {
		return "", errors.New("RPM rescue port exceeds the kernel poll descriptor range")
	}
	fd := int32(descriptor)
	transfer := func(data []byte, writing bool) error {
		event := int16(unix.POLLIN)
		if writing {
			event = unix.POLLOUT
		}
		for len(data) > 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			if time.Now().After(deadline) {
				return errors.New("RPM rescue controller exchange timed out")
			}
			fds := []unix.PollFd{{Fd: fd, Events: event}}
			n, err := unix.Poll(fds, 100)
			if err == unix.EINTR || n == 0 && err == nil {
				continue
			}
			if err != nil || fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
				return errors.Join(errors.New("RPM rescue controller connection closed"), err)
			}
			if writing {
				n, err = unix.Write(int(fd), data)
			} else {
				n, err = unix.Read(int(fd), data)
			}
			if err == unix.EAGAIN || err == unix.EINTR {
				continue
			}
			if err != nil || n <= 0 {
				return errors.Join(io.ErrUnexpectedEOF, err)
			}
			data = data[n:]
		}
		return nil
	}
	if err := transfer(request, true); err != nil {
		return "", err
	}
	var response [194]byte
	if err := transfer(response[:], false); err != nil {
		return "", err
	}
	key, err := verifyRPMRescueSessionResponse(request, response[:], expected)
	if err == nil && proof != nil {
		proof.ControllerRequest = string(request)
		proof.ControllerResponse = string(response[:])
	}
	return key, err
}

func captureRPMRescueSession(ctx context.Context, stage string, machine rpmRescueMachine, native rpmRescueNative, approval, expected string) (_ string, result error) {
	port, err := openRPMRescueSessionPort()
	if errors.Is(err, errRPMRescuePortAbsent) && expected == "" && stage == "ordinary" {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, port.Close()) }()
	return exchangeRPMRescueSession(ctx, port, stage, machine, native, approval, expected)
}
