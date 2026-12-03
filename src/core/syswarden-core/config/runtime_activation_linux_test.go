//go:build linux

package config

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/spf13/viper"
	"golang.org/x/sys/unix"
)

func runtimeCoreFixture(t *testing.T) (string, string, *activationRuntimeCustody) {
	t.Helper()
	t.Cleanup(viper.Reset)
	root, store, record := coreApprovedFixture(t)
	uid := activationFixtureOwnerUID(t)
	executable, err := runningCoreExecutableSHA256(uid)
	if err != nil {
		t.Fatal(err)
	}
	record.Schema, record.CoreExecutableSHA256 = activationExecutableApprovalSchema, executable
	raw, err := activationCanonical(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, activationApprovedName), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, activationLockName), nil, 0600); err != nil {
		t.Fatal(err)
	}
	owner := runtimeCoreOriginal(t, store, uid)
	t.Cleanup(func() { _ = owner.Close() })
	return root, store, owner
}

func runtimeCoreOriginal(t *testing.T, store string, uid uint32) *activationRuntimeCustody {
	t.Helper()
	root, directory, err := openActivationDirectory(store, uid)
	if err != nil {
		t.Fatal(err)
	}
	_, lock, err := readActivationFile(root, activationLockName, uid, 0)
	_ = root.Close()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := openActivationRuntimeCustody(store, uid, directory, lock)
	if err != nil {
		t.Fatal(err)
	}
	return owner
}

func TestRuntimeCoreStartupConsumesUnderOriginalCustody(t *testing.T) {
	root, store, exclusive := runtimeCoreFixture(t)
	uid := activationFixtureOwnerUID(t)
	entered := false
	loader := func(ctx context.Context, configPath, statePath string, ownerUID uint32) (Diagnostics, error) {
		entered = true
		if err := exclusive.acquire(true); err == nil {
			t.Fatal("runtime configuration was consumed before the shared fence")
		}
		if err := unix.Flock(int(exclusive.file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal("core consumption blocked parent application completion", err)
		}
		if err := unix.Flock(int(exclusive.file.Fd()), unix.LOCK_UN); err != nil {
			t.Fatal(err)
		}
		return loadApprovedConfigDirectory(ctx, configPath, statePath, ownerUID)
	}
	owner, _, err := loadRuntimeConfigDirectory(t.Context(), root, store, uid, loader)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if !entered {
		t.Fatal("approved production loader was not called")
	}
	if err := owner.Revalidate(); err != nil {
		t.Fatal(err)
	}
	if err := exclusive.acquire(true); err == nil {
		t.Fatal("successful startup released its runtime lease")
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if err := exclusive.acquire(true); err != nil {
		t.Fatal("actual close retained the runtime lease", err)
	}
}

func TestRuntimeCoreStartupExclusionAndFailureCleanup(t *testing.T) {
	for _, scenario := range []string{"exclusive-first", "loader-error", "cancel-before", "cancel-during", "namespace-replaced", "missing-lock", "historical-approval"} {
		t.Run(scenario, func(t *testing.T) {
			root, store, exclusive := runtimeCoreFixture(t)
			uid := activationFixtureOwnerUID(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			entered := false
			loader := func(ctx context.Context, configPath, statePath string, ownerUID uint32) (Diagnostics, error) {
				entered = true
				switch scenario {
				case "loader-error":
					return Diagnostics{}, errors.New("controlled pre-worker loader failure")
				case "cancel-during":
					cancel()
				case "namespace-replaced":
					name := filepath.Join(store, activationLockName)
					if err := os.Rename(name, name+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(name, nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				return loadApprovedConfigDirectory(ctx, configPath, statePath, ownerUID)
			}
			switch scenario {
			case "exclusive-first":
				if err := exclusive.acquire(true); err != nil {
					t.Fatal(err)
				}
			case "cancel-before":
				cancel()
			case "missing-lock":
				if err := os.Remove(filepath.Join(store, activationLockName)); err != nil {
					t.Fatal(err)
				}
			case "historical-approval":
				approval, err := readCoreActivationApproval(store, uid)
				if err != nil {
					t.Fatal(err)
				}
				approval.record.Schema, approval.record.CoreExecutableSHA256 = activationApprovalSchema, ""
				raw, err := activationCanonical(approval.record)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(store, activationApprovedName), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if owner, _, err := loadRuntimeConfigDirectory(ctx, root, store, uid, loader); err == nil {
				_ = owner.Close()
				t.Fatal("unsafe runtime startup succeeded")
			}
			if (scenario == "exclusive-first" || scenario == "cancel-before" || scenario == "missing-lock" || scenario == "historical-approval") && entered {
				t.Fatal("refused startup reached configuration consumption")
			}
			if scenario == "loader-error" || scenario == "cancel-during" || scenario == "cancel-before" || scenario == "historical-approval" {
				if err := exclusive.acquire(true); err != nil {
					t.Fatal("failed pre-worker startup leaked runtime custody", err)
				}
			}
			if scenario == "missing-lock" {
				if _, err := os.Lstat(filepath.Join(store, activationLockName)); !os.IsNotExist(err) {
					t.Fatal("missing-lock refusal created a replacement", err)
				}
			}
		})
	}
}

func TestRuntimeCoreProcessLease(t *testing.T) {
	if os.Getenv("SYSWARDEN_RUNTIME_LEASE_CHILD") == "1" {
		ctx, cancel := context.WithCancel(context.Background())
		var err error
		processRuntimeActivation, _, err = loadRuntimeConfigDirectory(ctx, os.Getenv("SYSWARDEN_RUNTIME_LEASE_CONFIG"), os.Getenv("SYSWARDEN_RUNTIME_LEASE_STATE"), activationFixtureOwnerUID(t), loadApprovedConfigDirectory)
		if err != nil {
			t.Fatal(err)
		}
		worker := make(chan struct{})
		go func() { <-worker }()
		cancel()
		runtime.GC()
		if err := processRuntimeActivation.Revalidate(); err != nil {
			t.Fatal(err)
		}
		fmt.Println("runtime-lease-held-after-cancel")
		var command [1]byte
		if _, err := os.Stdin.Read(command[:]); err != nil || command[0] != 'x' {
			t.Fatal("missing bounded parent exit command", err)
		}
		// Deliberately leave the worker alive. Only actual process exit may
		// release this lease, not context cancellation or the test's return.
		os.Exit(0)
	}
	root, store, exclusive := runtimeCoreFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestRuntimeCoreProcessLease$")
	child.Env = append(os.Environ(), "SYSWARDEN_RUNTIME_LEASE_CHILD=1", "SYSWARDEN_RUNTIME_LEASE_CONFIG="+root, "SYSWARDEN_RUNTIME_LEASE_STATE="+store)
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
		_ = stdin.Close()
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "runtime-lease-held-after-cancel\n" {
		t.Fatal("child did not retain original lease through cancellation and GC", line, err)
	}
	if err := exclusive.acquire(true); err == nil {
		t.Fatal("live canceled core released runtime custody")
	}
	if _, err := stdin.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	waited = true
	if err := exclusive.acquire(true); err != nil {
		t.Fatal("actual process exit did not release the OFD", err)
	}
}
