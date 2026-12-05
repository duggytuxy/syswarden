//go:build linux

package system

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDebianSignedTerminalRequiresTheCompleteOriginal(t *testing.T) {
	const data = "#!/bin/sh\nexit $?\n: <<'SYSWARDEN_SIGNED_DEB_TERMINAL_V2'\n#!/bin/sh\nexit 8\nSYSWARDEN_SIGNED_DEB_TERMINAL_V2\n"
	for _, row := range []struct {
		name, script, approved string
		success                bool
	}{
		{"original", data, data, true},
		{"digest", data, data + "other", false},
		{"normal prerm", "#!/bin/sh\nexit 0\n", "#!/bin/sh\nexit 0\n", false},
		{"trailing", data + "exit 0", data + "exit 0", false},
		{"duplicate", data + data, data + data, false},
		{"mutable entry", strings.Replace(data, "exit $?", "true", 1), strings.Replace(data, "exit $?", "true", 1), false},
	} {
		t.Run(row.name, func(t *testing.T) {
			f, err := os.CreateTemp(t.TempDir(), "prerm")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err = f.WriteString(row.script); err != nil {
				t.Fatal(err)
			}
			script, err := extractDebianSignedTerminal(f, fmt.Sprintf("%x", sha256.Sum256([]byte(row.approved))))
			if (err == nil) != row.success || row.success && string(script) != "#!/bin/sh\nexit 8" {
				t.Fatalf("script %q, error %v", script, err)
			}
		})
	}
}

func TestDebianSignedTerminalRequiresItsOwnWholeBackendLease(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "lock")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if attestDebTerminalLease(f) == nil {
		t.Fatal("accepted unlocked backend")
	}
	lock := unix.Flock_t{Type: unix.F_WRLCK, Start: 1}
	if err := unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &lock); err != nil {
		t.Fatal(err)
	}
	if attestDebTerminalLease(f) == nil {
		t.Fatal("accepted partial backend lock")
	}
	lock.Start = 0
	if err := unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &lock); err != nil {
		t.Fatal(err)
	}
	if err := attestDebTerminalLease(f); err != nil {
		t.Fatal(err)
	}
	other, err := os.OpenFile(f.Name(), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if attestDebTerminalLease(other) == nil {
		t.Fatal("accepted conflicting other open description")
	}
}
