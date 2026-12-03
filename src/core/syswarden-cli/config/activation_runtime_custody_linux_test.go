//go:build linux

package config

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func runtimeCustodyFixture(t *testing.T) (*ActivationPolicy, activationApprovalStore, ActivationApprovalRequest, *ActivationApproval, *activationRuntimeCustody) {
	t.Helper()
	policy, store, request := activationApprovalFixture(t)
	request.CoreExecutableSHA256 = strings.Repeat("c", 64)
	approval := approveActivationFixture(t, policy, store, request)
	root, directory, err := openActivationDirectory(store.path, store.uid)
	if err != nil {
		t.Fatal(err)
	}
	_, lock, err := readActivationFile(root, activationLockName, store.uid, 0)
	_ = root.Close()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := openActivationRuntimeCustody(store.path, store.uid, directory, lock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	return policy, store, request, approval, owner
}

func TestActivationRuntimeCustodyDomainParity(t *testing.T) {
	local, err := os.ReadFile("activation_runtime_custody_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	core, err := os.ReadFile("../../syswarden-core/config/activation_runtime_custody_linux.go")
	if err != nil || !bytes.Equal(local, core) {
		t.Fatal("runtime lock protocol differs between producer and core", err)
	}
}

func TestActivationRuntimeCustodyAllowsChangedApprovalAndNestedCompletion(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	policy, store, request, original, runtime := runtimeCustodyFixture(t)
	if err := runtime.acquire(false); err != nil {
		t.Fatal(err)
	}
	command, err := policy.holdApprovedUseAt(t.Context(), store, original.digest)
	if err != nil {
		t.Fatal("core runtime SH conflicted with command flock SH", err)
	}
	nested, err := policy.holdApprovedUseAt(t.Context(), store, original.digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := nested.Close(); err != nil {
		t.Fatal(err)
	}
	if err := command.MarkApplied(t.Context()); err != nil {
		t.Fatal("runtime SH prevented parent MarkApplied", err)
	}
	if err := command.Close(); err != nil {
		t.Fatal(err)
	}
	if err := SetValidatedProfileName(policy.root, "RuntimeLeaseChangedPolicy"); err != nil {
		t.Fatal("runtime SH blocked ordinary configuration edit", err)
	}
	changed, err := CaptureActivationPolicy(t.Context(), policy.root)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviousApprovalSHA256 = original.digest
	request.PlanSHA256 = strings.Repeat("d", 64)
	request.ApprovedPlanSHA256 = request.PlanSHA256
	request.Operation = "reload"
	approval := approveActivationFixture(t, changed, store, request)
	if approval.digest == original.digest {
		t.Fatal("changed-policy approval did not change")
	}
	command, err = changed.holdApprovedUseAt(t.Context(), store, approval.digest)
	if err != nil {
		t.Fatal(err)
	}
	defer command.Close()
	if err := command.MarkApplied(t.Context()); err != nil {
		t.Fatal("runtime SH prevented reload completion", err)
	}
	if err := runtime.Revalidate(); err != nil {
		t.Fatal("ordinary publication changed original runtime lock", err)
	}
}

func TestActivationRuntimeCustodyBlocksRealRetirementBeforeIntent(t *testing.T) {
	_, store, _, _, runtime := runtimeCustodyFixture(t)
	if err := runtime.acquire(false); err != nil {
		t.Fatal(err)
	}
	removal, err := inspectActivationStateRemovalAt(store)
	if err != nil {
		t.Fatal("inspection must remain possible before runtime exclusion", err)
	}
	defer removal.Close()
	before := intentFixtureFiles(t, store.path)
	if err := removal.Retire(); err == nil {
		t.Fatal("retirement bypassed live core-equivalent runtime custody")
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(store.path), activationRetirementName)); !os.IsNotExist(err) {
		t.Fatal("conflict published retirement intent", err)
	}
	if !reflect.DeepEqual(before, intentFixtureFiles(t, store.path)) {
		t.Fatal("conflict changed approval")
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	if err := removal.Retire(); err != nil {
		t.Fatal("retirement after actual runtime owner close failed", err)
	}
	if removal.runtime == nil || !removal.runtime.held || !removal.runtime.lockRemoved || !removal.runtime.directoryRemoved {
		t.Fatal("retirement did not retain the original exclusive descriptor")
	}
	if err := removal.runtime.Revalidate(); err != nil {
		t.Fatal("unlinked original descriptor lost custody", err)
	}
	if err := removal.Revalidate(); err != nil {
		t.Fatal(err)
	}
}

func TestActivationRuntimeCustodyRejectsReplacementAndKernelUnlock(t *testing.T) {
	for _, change := range []string{"lock-replacement", "directory-replacement", "parent-replacement", "explicit-unlock", "wrong-range", "downgrade"} {
		t.Run(change, func(t *testing.T) {
			_, store, _, _, owner := runtimeCustodyFixture(t)
			if err := owner.acquire(true); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "lock-replacement":
				name := filepath.Join(store.path, activationLockName)
				if err := os.Rename(name, name+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "directory-replacement":
				if err := os.Rename(store.path, store.path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(store.path, 0700); err != nil {
					t.Fatal(err)
				}
			case "parent-replacement":
				parent := filepath.Dir(store.path)
				if err := os.Rename(parent, parent+".original"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(parent + ".original") })
				if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
			case "explicit-unlock", "wrong-range", "downgrade":
				lock := unix.Flock_t{Type: unix.F_UNLCK, Whence: 0, Start: 0, Len: 1}
				if err := unix.FcntlFlock(owner.file.Fd(), unix.F_OFD_SETLK, &lock); err != nil {
					t.Fatal(err)
				}
				if change != "explicit-unlock" {
					lock.Type = unix.F_WRLCK
					if change == "wrong-range" {
						lock.Start = 1
					} else {
						lock.Type = unix.F_RDLCK
					}
					if err := unix.FcntlFlock(owner.file.Fd(), unix.F_OFD_SETLK, &lock); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := owner.Revalidate(); err == nil {
				t.Fatal("lost original runtime authority was accepted")
			}
		})
	}
}

func TestActivationRuntimeCustodyDoesNotCreateMissingCurrentLock(t *testing.T) {
	_, store, _, _, owner := runtimeCustodyFixture(t)
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(store.path, activationLockName)
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if removal, err := inspectActivationStateRemovalAt(store); err == nil {
		_ = removal.Close()
		t.Fatal("missing current lock was adopted")
	}
	if _, err := os.Lstat(name); !os.IsNotExist(err) {
		t.Fatal("refusal created a lock", err)
	}
}
