//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalHeldFlockRequiresOriginalLifecycle(t *testing.T) {
	raw := "pos:\t0\nflags:\t02100002\nmnt_id:\t61\nino:\t12345\nlock:\t1: FLOCK ADVISORY WRITE 54321 00:25:12345 0 EOF\n"
	for _, kind := range []string{"live", "zombie", "reaped", "zero-live", "foreign-live", "foreign-exited", "unbound", "unlocked", "shared", "bad-mount"} {
		t.Run(kind, func(t *testing.T) {
			wire, pid, exited, mount := raw, 54321, false, uint64(61)
			switch kind {
			case "zombie":
				exited = true
			case "reaped":
				exited = true
				wire = strings.Replace(raw, "54321", "0", 1)
			case "zero-live":
				wire = strings.Replace(raw, "54321", "0", 1)
			case "foreign-live":
				wire = strings.Replace(raw, "54321", "123", 1)
			case "foreign-exited":
				exited = true
				wire = strings.Replace(raw, "54321", "123", 1)
			case "unbound":
				pid = 0
				exited = true
				wire = strings.Replace(raw, "54321", "0", 1)
			case "unlocked":
				wire = strings.Split(raw, "lock:")[0]
				exited = true
			case "shared":
				wire = strings.Replace(raw, "WRITE", "READ", 1)
				exited = true
			case "bad-mount":
				mount++
				exited = true
			}
			_, err := parseAPKRemovalRetainedFlock([]byte(wire), pid, exited, 12345, mount)
			valid := kind == "live" || kind == "zombie" || kind == "reaped"
			if (err == nil) != valid {
				t.Fatal("unexpected held-record verdict", err)
			}
		})
	}
	zero := strings.Replace(raw, "54321", "0", 1)
	if _, err := parseAPKRemovalDescriptorFlock([]byte(zero), 0, 12345, 61); err == nil {
		t.Fatal("live parser admitted a reaped owner")
	}
}

func TestAPKRemovalHeldLockLifetime(t *testing.T) {
	for _, kind := range []string{"live-close", "native-exit", "explicit-unlock", "cancelled", "nil-context", "wrong-phase", "closed-pidfd"} {
		t.Run(kind, func(t *testing.T) {
			host, native, proposal, command, input, reader, waited := apkLockRetentionFixture(t)
			kept, err := holdAPKRemovalNativeLock(t.Context(), host, native, proposal)
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
				t.Skip("host does not permit original child descriptor duplication; native coverage is required")
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = kept.Close() })
			proof, err := kept.Observe(t.Context(), false)
			if err != nil || proof.Exited || proof.Original.Native != native || !validSHA256(proof.InfoSHA256) {
				t.Fatal(proof, err)
			}
			if kind == "live-close" {
				if err = kept.Close(); err != nil {
					t.Fatal(err)
				}
				apkLockRetentionConflict(t, host, true)
				if _, err = kept.Observe(t.Context(), false); err == nil {
					t.Fatal("closed custody reused")
				}
				return
			}
			ctx := t.Context()
			terminated := false
			switch kind {
			case "native-exit":
				if _, err = fmt.Fprintln(input, "exit"); err != nil {
					t.Fatal(err)
				}
				if err = command.Wait(); err != nil {
					t.Fatal(err)
				}
				*waited = true
				terminated = true
			case "explicit-unlock":
				if _, err = fmt.Fprintln(input, "unlock"); err != nil {
					t.Fatal(err)
				}
				if line, err := reader.ReadString('\n'); err != nil || line != "unlocked\n" {
					t.Fatal(line, err)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-context":
				ctx = nil
			case "wrong-phase":
				terminated = true
			case "closed-pidfd":
				if err = kept.pidfd.Close(); err != nil {
					t.Fatal(err)
				}
			}
			proof, err = kept.Observe(ctx, terminated)
			if kind == "native-exit" {
				if err != nil || !proof.Exited {
					t.Fatal(proof, err)
				}
				apkLockRetentionConflict(t, host, true)
				if err = kept.Close(); err != nil {
					t.Fatal(err)
				}
				apkLockRetentionConflict(t, host, false)
			} else {
				if err == nil {
					t.Fatal("invalid custody admitted", kind)
				}
				if _, err = kept.Observe(t.Context(), false); err == nil {
					t.Fatal("failed custody regained authority")
				}
				apkLockRetentionConflict(t, host, kind != "explicit-unlock")
			}
		})
	}
}

func TestAPKRemovalHeldLockRefusesMissingAuthority(t *testing.T) {
	if c, err := holdAPKRemovalNativeLock(nil, "/", apkNativeProcess{}, nil); c != nil || err == nil { //nolint:staticcheck // SA1012: The missing caller context must be refused.
		t.Fatal("missing authority accepted")
	}
	var empty *apkRemovalNativeLockCustody
	if err := empty.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := empty.Observe(t.Context(), false); err == nil {
		t.Fatal("absent custody accepted")
	}
	if _, err := apkRemovalLockOwnerExited(t.Context(), nil); err == nil {
		t.Fatal("missing pidfd accepted")
	}
	// A closed descriptor must not be mistaken for a live owner after Poll
	// ignores a negative descriptor number. Explicit validity is mandatory.
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = apkRemovalLockOwnerExited(t.Context(), f); err == nil {
		t.Fatal("closed pidfd appeared alive")
	}
}
