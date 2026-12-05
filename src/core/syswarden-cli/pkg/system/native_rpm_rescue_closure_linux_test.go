//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRPMRescueColdSessionRetainsAuthenticatedWire(t *testing.T) {
	ordinary := rpmRescueTestScope(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, valid := range []bool{false, true} {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		endpoint := os.NewFile(uintptr(fds[0]), "guest")
		controller := os.NewFile(uintptr(fds[1]), "controller")
		binding := rpmRescueReturnBinding{strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)}
		request, err := binding.challenge("return", ordinary.Machine, ordinary.Native, strings.Repeat("a", 64))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			defer controller.Close()
			line := make([]byte, len(request))
			if _, err := io.ReadFull(controller, line); err != nil {
				done <- err
				return
			}
			sig := ed25519.Sign(key, line)
			if !valid {
				sig[0] ^= 1
			}
			_, err := io.WriteString(controller, hex.EncodeToString(pub)+" "+hex.EncodeToString(sig)+"\n")
			done <- err
			// Keep the socket connected until the guest has consumed the reply.
			var end [1]byte
			_, _ = controller.Read(end[:])
		}()
		var proof rpmRescueSignedReturn
		digest, gotErr := exchangeRPMRescueSessionWire(t.Context(), endpoint, request, apkTransitionDigest(pub), &proof)
		_ = endpoint.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !valid {
			if gotErr == nil || proof != (rpmRescueSignedReturn{}) || digest != "" {
				t.Fatal("unauthenticated proof escaped")
			}
			continue
		}
		if gotErr != nil || digest != apkTransitionDigest(pub) {
			t.Fatal("missing authenticated cold witness", gotErr)
		}
		if checked, err := verifyRPMRescueSessionResponse([]byte(proof.ControllerRequest), []byte(proof.ControllerResponse), digest); err != nil || checked != digest {
			t.Fatal("recorded wire does not verify", err)
		}
	}
}

func TestPrivateTerminalRecordPreservesFirstPublication(t *testing.T) {
	path := t.TempDir()
	dir, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	const name = "terminal-closed.json"
	write := func(raw []byte, guard func() error) error {
		return publishPrivateTerminalRecord(dir, name, raw, 128, "return record", guard)
	}
	ok := func() error { return nil }
	refused := errors.New("custody closed")
	original := []byte("first exact record\n")
	if err := write(original, func() error { return refused }); !errors.Is(err, refused) {
		t.Fatal("custody error lost", err)
	}
	if _, err := dir.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("record visible before approval", err)
	}
	if err := write(original, ok); err != nil {
		t.Fatal(err)
	}
	held, err := dir.root.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := write(original, ok); err != nil {
		t.Fatal(err)
	}
	if err := write([]byte("other return\n"), ok); err == nil {
		t.Fatal("original return replaced")
	}
	current, err := dir.root.Lstat(name)
	if err != nil || !os.SameFile(held, current) {
		t.Fatal("original receipt identity changed")
	}
	got, err := readAPKTransitionBytes(dir, name, 128)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatal("original receipt bytes changed", err)
	}
}

func TestRPMRescueClosureHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := publishRPMRescueReturn(ctx, nil, nil, rpmRescueReturnRecord{}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
