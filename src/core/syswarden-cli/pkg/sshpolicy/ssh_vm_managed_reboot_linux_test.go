//go:build linux

package sshpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"reflect"
	"testing"
	"time"
)

type sshVMManagedReboot struct {
	Plan          string            `json:"plan"`
	Package       string            `json:"package"`
	Mode          string            `json:"mode"`
	Boot          string            `json:"boot"`
	Original      sshRecoveryImage  `json:"original"`
	Managed       sshRecoveryImage  `json:"managed"`
	History       map[string]string `json:"history"`
	Administrator map[string]string `json:"administrator"`
}

func isolatedSSHVMStageManagedReboot(t *testing.T, ctx context.Context, plan string, original sshRecoveryImage, name string) {
	t.Helper()
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	if name != "syswarden" && name != "syswarden-base" && name != "standalone" {
		t.Fatal("managed reboot requires a full candidate lifecycle fixture")
	}
	_, mode := isolatedSSHVMNativePackage(t)
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	state := sshVMManagedReboot{Plan: plan, Package: name, Mode: mode, Boot: string(boot), Original: original,
		Managed: recoveryImage(isolatedSSHMainImage(t)), History: isolatedSSHRecoveryHistory(t, ctx),
		Administrator: isolatedSSHVMAdminSnapshot(t, ctx, "before-managed-reboot")}
	if !lowerDigest.MatchString(state.History[sshActivationAcceptedName]) {
		t.Fatal("managed reboot has no recorded acceptance")
	}
	wire, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot("/root/lab")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.WriteFile("managed-reboot-state.json", wire, 0600); err != nil {
		t.Fatal(err)
	}
	key, err := isolatedSSHFixtureClientKey(t)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if err := root.WriteFile("reboot-client", key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("phase", []byte("managed-active\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Log("accepted managed policy staged for a distinct kernel reboot; post-boot consumption and recovery remain unproved")
}

func TestSSHIsolatedVMManagedPolicyRebootOracle(t *testing.T) {
	if os.Getenv("SYSWARDEN_SSH_VM_MANAGED_REBOOT_CONTINUE") != "1" {
		t.Skip("requires a separate boot of the private accepted-policy guest")
	}
	requireSSHIsolatedSystemdFixture(t)
	requireSSHIsolatedVMFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	root, err := os.OpenRoot("/root/lab")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	wire, err := root.ReadFile("managed-reboot-state.json")
	if err != nil {
		t.Fatal(err)
	}
	var state sshVMManagedReboot
	if err := json.Unmarshal(wire, &state); err != nil {
		t.Fatal(err)
	}
	name, mode := isolatedSSHVMNativePackage(t)
	if name != state.Package || mode != state.Mode || !lowerDigest.MatchString(state.Plan) {
		t.Fatal("managed reboot candidate identity or plan changed")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || string(boot) == state.Boot || state.Boot == "" {
		t.Fatal("managed-policy scenario did not observe a distinct kernel boot", err)
	}
	if !reflect.DeepEqual(state.Managed, recoveryImage(isolatedSSHMainImage(t))) ||
		!reflect.DeepEqual(state.History, isolatedSSHRecoveryHistory(t, ctx)) ||
		!reflect.DeepEqual(state.Administrator, isolatedSSHVMAdminSnapshot(t, ctx, "after-managed-reboot")) {
		t.Fatal("managed reboot changed accepted history or administrator state")
	}
	if _, err := InspectRemovalEvidence(ctx); err == nil {
		t.Fatal("reboot cleared active SSH removal refusal")
	}
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	// This authenticates a new connection and exercises forwarding after boot.
	// Historical acceptance alone is never treated as post-boot consumption.
	isolatedSSHForwardProbe(t, backend.Addr().String(), false)
	if _, err := os.Lstat("/run/syswarden-ssh-native-oracle/client"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reboot controller credential was not removed before target execution", err)
	}
	isolatedSSHVMRestoreAndErase(t, ctx, backend, state.Plan, state.Original, state.Package, isolatedSSHVMCompleteCLI)
	t.Log("accepted-policy reboot, fresh authenticated managed behavior and independently approved original restoration passed; removal reboot remains separate")
}
