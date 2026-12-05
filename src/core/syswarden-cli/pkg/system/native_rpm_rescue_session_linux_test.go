//go:build linux

package system

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRPMRescueSessionRequiresFreshSignedChallenge(t *testing.T) {
	ordinary := rpmRescueTestScope(t)
	challenge, err := rpmRescueChallenge("verify", ordinary.Machine, ordinary.Native, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	response := []byte(hex.EncodeToString(public) + " " + hex.EncodeToString(ed25519.Sign(private, challenge)) + "\n")
	if _, err := verifyRPMRescueSessionResponse(challenge, response, apkTransitionDigest(public)); err != nil {
		t.Fatal(err)
	}
	next, err := rpmRescueChallenge("verify", ordinary.Machine, ordinary.Native, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyRPMRescueSessionResponse(next, response, apkTransitionDigest(public)); err == nil {
		t.Fatal("a previous controller response was reused")
	}
	if _, err := verifyRPMRescueSessionResponse(challenge, response, strings.Repeat("b", 64)); err == nil {
		t.Fatal("an unrelated controller session was accepted")
	}
}

func TestRPMRescueOpenRemainsAtOriginalDirectory(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "stage")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.close()
	file, err := openRPMRescueFileAt(directory, "frontend.py", unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0400)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := directory.root.Symlink("frontend.py", "alias"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, filepath.Join(base, "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	held, err := openRPMRescueFileAt(directory, "frontend.py", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	for _, name := range []string{"alias", "../frontend.py", "/frontend.py"} {
		if f, err := openRPMRescueFileAt(directory, name, unix.O_RDONLY, 0); err == nil {
			t.Fatalf("accepted nonlocal or linked file %q (close error: %v)", name, f.Close())
		}
	}
}

func TestRPMRescueSessionRejectsClosedDescriptor(t *testing.T) {
	port, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	if err := port.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := exchangeRPMRescueSessionWire(t.Context(), port, nil, "", nil); err == nil || !strings.Contains(err.Error(), "poll descriptor range") {
		t.Fatalf("expected the closed descriptor to fail its range check, got %v", err)
	}
	var info unix.Stat_t
	if err := unix.Stat("/dev/null", &info); err != nil {
		t.Fatal(err)
	}
	if err := verifyRPMRescuePortName(info.Rdev); err == nil || errors.Is(err, errRPMRescuePortAbsent) {
		t.Fatal("an unrelated kernel device was treated as the controller or an absent port")
	}
}
