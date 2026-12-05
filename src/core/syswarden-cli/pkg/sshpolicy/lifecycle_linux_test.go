//go:build linux

package sshpolicy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func sshLifecycleFixture(t *testing.T) *inventoryFixture {
	t.Helper()
	f := newInventoryFixture(t, includeDropIns)
	f.write("/var/lib/syswarden/.fixture", "private lifecycle fixture")
	f.write("/root/.fixture", "private existing host anchor")
	return f
}

func openFixtureLifecycle(t *testing.T, f *inventoryFixture, exclusive bool) (*RemovalLifecycle, error) {
	t.Helper()
	root, err := os.Open(f.base)
	if err != nil {
		t.Fatal(err)
	}
	purpose := sshMutationLifecycle
	if exclusive {
		purpose = productRemovalLifecycle
	}
	lease, err := openSSHLifecycle(t.Context(), root, os.Geteuid(), purpose)
	if err != nil {
		_ = root.Close()
	}
	return lease, err
}

func TestSSHLifecycleChild(t *testing.T) {
	if os.Getenv("SYSWARDEN_SSH_LIFECYCLE_FIXTURE") != "1" {
		t.Skip("requires the private lifecycle fixture")
	}
	root := os.NewFile(3, "inherited-private-lifecycle-fixture")
	if root == nil {
		t.Fatal("missing inherited fixture descriptor")
	}
	lease, err := openSSHLifecycle(t.Context(), root, os.Geteuid(), sshMutationLifecycle)
	if err != nil {
		_ = root.Close()
		t.Fatal(err)
	}
	defer lease.Close()
	fmt.Println("shared-lease-held")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestSSHLifecycleSerializesBothRemovalOrderings(t *testing.T) {
	f := sshLifecycleFixture(t)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), executable, "-test.run=^TestSSHLifecycleChild$") // #nosec G204 -- Execute only this test binary with one fixed child test and an inherited temporary-root descriptor, without a shell.
	command.Env = []string{"SYSWARDEN_SSH_LIFECYCLE_FIXTURE=1", "GOMAXPROCS=2"}
	command.ExtraFiles = []*os.File{f.root}
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = input.Close()
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	})
	if line, err := bufio.NewReader(output).ReadString('\n'); err != nil || line != "shared-lease-held\n" {
		t.Fatal(line, err)
	}
	// An independently running SSH mutator wins first. Removal has no lease
	// and cannot proceed to publication of a durable tombstone or other effect.
	if lease, err := openFixtureLifecycle(t, f, true); lease != nil || !errors.Is(err, unix.EWOULDBLOCK) {
		if lease != nil {
			_ = lease.Close()
		}
		t.Fatal("removal overlapped active SSH", err)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
	removal, err := openFixtureLifecycle(t, f, true)
	if err != nil {
		t.Fatal(err)
	}
	defer removal.Close()
	if lease, err := openFixtureLifecycle(t, f, false); lease != nil || !errors.Is(err, unix.EWOULDBLOCK) {
		if lease != nil {
			_ = lease.Close()
		}
		t.Fatal("SSH overlapped barrier publication", err)
	}
	if err := removal.Revalidate(); err != nil {
		t.Fatal(err)
	}
	f.write("/var/lib/syswarden/removal-in-progress-v1", "SYSWARDEN_REMOVAL_V1\nstate=in-progress\n")
	if err := removal.Revalidate(); err != nil {
		t.Fatal(err)
	}
	if err := removal.Close(); err != nil {
		t.Fatal(err)
	}
	// The kernel lock may now be released. The durable barrier still excludes
	// every later SSH mutation even after process exit or a fresh invocation.
	if lease, err := openFixtureLifecycle(t, f, false); lease != nil || err == nil {
		if lease != nil {
			_ = lease.Close()
		}
		t.Fatal("SSH crossed durable removal barrier")
	}
}

func TestSSHLifecycleIdentityAndEveryBarrierStayFailClosed(t *testing.T) {
	for _, scenario := range []string{"stable", "inode-replacement", "mount-identity", "closed", "removal-in-progress-v1", "removal-in-progress-v1.new", "removed-awaiting-purge-v1", "finalizing", "finalizing-new"} {
		t.Run(scenario, func(t *testing.T) {
			f := sshLifecycleFixture(t)
			lease, err := openFixtureLifecycle(t, f, false)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			switch scenario {
			case "inode-replacement":
				if err := os.Rename(f.path("/root"), f.path("/root.previous")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(f.path("/root"), 0700); err != nil {
					t.Fatal(err)
				}
			case "mount-identity":
				lease.mount++
			case "closed":
				if err := lease.Close(); err != nil {
					t.Fatal(err)
				}
			case "finalizing":
				f.write("/var/lib/.syswarden-removal-finalizing-v1", "uncertain bytes still fence")
			case "finalizing-new":
				f.write("/var/lib/.syswarden-removal-finalizing-v1.new", "partial bytes still fence")
			case "stable":
			default:
				f.write(filepath.Join("/var/lib/syswarden", scenario), "partial bytes still fence")
			}
			if err := lease.RequireNoRemoval(); (err == nil) != (scenario == "stable") {
				t.Fatal("lifecycle boundary changed authority", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f := sshLifecycleFixture(t)
	if lease, err := openSSHLifecycle(ctx, f.root, os.Geteuid(), sshMutationLifecycle); lease != nil || !errors.Is(err, context.Canceled) {
		t.Fatal(lease, err)
	}
}

func TestSSHLifecycleRefusesMissingOrNonPrivateHostAnchorBeforeEffects(t *testing.T) {
	for _, scenario := range []string{"missing", "world-readable", "group-readable", "symlink"} {
		t.Run(scenario, func(t *testing.T) {
			f := sshLifecycleFixture(t)
			switch scenario {
			case "missing":
				if err := os.Remove(f.path("/root/.fixture")); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(f.path("/root")); err != nil {
					t.Fatal(err)
				}
			case "world-readable":
				if err := os.Chmod(f.path("/root"), 0755); err != nil {
					t.Fatal(err)
				} // #nosec G302 -- Deliberately public temporary directory; both lifecycle modes must refuse it.
			case "group-readable":
				if err := os.Chmod(f.path("/root"), 0750); err != nil {
					t.Fatal(err)
				} // #nosec G302 -- Deliberately group-readable temporary directory; both lifecycle modes must refuse it.
			case "symlink":
				if err := os.Rename(f.path("/root"), f.path("/root.original")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("root.original", f.path("/root")); err != nil {
					t.Fatal(err)
				}
			}
			for _, exclusive := range []bool{false, true} {
				lease, err := openFixtureLifecycle(t, f, exclusive)
				if lease != nil {
					_ = lease.Close()
				}
				if err == nil {
					t.Fatal("unsafe host anchor authorized lifecycle effects")
				}
			}
			if _, err := os.Lstat(f.path("/var/lib/syswarden/removal-in-progress-v1")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refusal published removal barrier", err)
			}
		})
	}
}

func TestSSHLifecycleReadOnlyProductRemovalHome(t *testing.T) {
	f := sshLifecycleFixture(t)
	const key = "/root/.ssh/authorized_keys"
	f.write(key, "fixture administrator key data")
	if err := f.chmod("/root", 0550); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.chmod("/root", 0700) })
	for _, purpose := range []sshLifecyclePurpose{sshMutationLifecycle, privateRemovalLifecycle} {
		if lease, err := openSSHLifecycle(t.Context(), f.root, os.Geteuid(), purpose); lease != nil || err == nil {
			t.Fatal("read-only product removal home authorized another lifecycle")
		}
	}
	lease, err := openFixtureLifecycle(t, f, true)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if lease.absenceContext == nil {
		t.Fatal("expected an absence-only removal lease")
	}
	if second, err := openFixtureLifecycle(t, f, true); second != nil || !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("concurrent removal escaped the existing directory lock", err)
	}
	if err := lease.Revalidate(); err != nil {
		t.Fatal(err)
	}
	if err := f.chmod("/root", 0700); err != nil {
		t.Fatal(err)
	}
	if err := lease.Revalidate(); err == nil {
		t.Fatal("removal accepted changed home permissions")
	}
	if concurrent, err := openFixtureLifecycle(t, f, false); concurrent != nil || !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("SSH mutation escaped the existing directory lock after a mode change", err)
	}
	data, err := os.ReadFile(f.path(key))
	if err != nil || string(data) != "fixture administrator key data" {
		t.Fatal("administrator key changed", err)
	}
	if _, err := os.Lstat(f.path(sshRemovalBackupParent)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only inspection created a recovery directory", err)
	}
}

func TestSSHLifecycleReadOnlyProductRemovalRequiresAbsentSSHState(t *testing.T) {
	for _, name := range []string{
		IntentPath, sshAccessAuthorityPath, sshRestoredAccessAuthorityPath, DropInPath,
		sshStateParent + "/" + sshStateName, sshStateParent + "/" + sshOwnerName,
		sshStateParent + "/" + sshStateStagePrefix + "fixture",
		sshStateParent + "/" + sshAbortedPrefix + "fixture",
		sshStateParent + "/" + sshRetiredPrefix + "fixture",
		sshStateParent + "/" + sshRetirementReceiptPrefix + "fixture",
		sshStateParent + "/" + sshRestoredPrefix + "fixture",
		sshRemovalBackupParent + "/" + sshRemovalBackupPrefix + "fixture",
		"/etc/ssh/.syswarden-ssh-main-fixture", "/etc/ssh/sshd_config.d/.syswarden-ssh-drop-fixture",
	} {
		t.Run(filepath.Base(name), func(t *testing.T) {
			f := sshLifecycleFixture(t)
			if err := f.chmod("/root", 0550); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.chmod("/root", 0700) })
			lease, err := openFixtureLifecycle(t, f, true)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			f.write(name, "fixture preserved evidence")
			if err := lease.Revalidate(); err == nil {
				t.Fatal("new SSH state authorized read-only removal")
			}
			if err := lease.Close(); err != nil {
				t.Fatal(err)
			}
			if next, err := openFixtureLifecycle(t, f, true); next != nil || err == nil {
				t.Fatal("existing SSH state authorized read-only removal")
			}
			data, err := os.ReadFile(f.path(name))
			if err != nil || string(data) != "fixture preserved evidence" {
				t.Fatal("SSH state changed", err)
			}
		})
	}
}
