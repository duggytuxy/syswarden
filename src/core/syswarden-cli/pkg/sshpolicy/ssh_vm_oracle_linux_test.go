//go:build linux

package sshpolicy

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

// This test-only gate permits the actual initial guest namespace solely in the
// disposable, network-free AMD64 QEMU oracle. No environment flag alone can
// turn the normal rootless fixture into an installed-host service test.
func requireSSHIsolatedVMFixture(t *testing.T) {
	t.Helper()
	if os.Getenv("SYSWARDEN_SSH_ISOLATED_VM_ORACLE_TEST") != "1" {
		t.Fatal("initial user namespace is prohibited outside the guarded VM oracle")
	}
	for name, expected := range map[string]string{
		"/sys/class/dmi/id/product_name": "SysWarden SSH Native Oracle\n",
		"/sys/class/dmi/id/sys_vendor":   "SysWarden Local Validation\n",
	} {
		value, err := os.ReadFile(name) // #nosec G304 -- Closed map of two literal DMI sysfs names; read-only qualification of the isolated VM.
		if err != nil || string(value) != expected {
			t.Fatal("isolated VM DMI identity differs", err)
		}
	}
	expected, err := os.ReadFile("/oracle/vm-uuid")
	actual, actualErr := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil || actualErr != nil || len(expected) != 37 || !bytes.Equal(bytes.ToLower(actual), expected) {
		t.Fatal("isolated VM artifact identity differs", err, actualErr)
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil || !strings.Contains(string(cmdline), "syswarden_ssh_oracle="+strings.TrimSpace(string(expected))) {
		t.Fatal("isolated VM kernel marker differs", err)
	}
	interfaces, err := os.ReadDir("/sys/class/net")
	if err != nil || len(interfaces) != 1 || interfaces[0].Name() != "lo" {
		t.Fatal("isolated VM must have no external network interface", err)
	}
}

// This exercises the supported production build qualifier without dispatching.
// It runs only inside the uniquely identified network-free full-kernel guest.
func TestSSHIsolatedVMQualifiedBuildOracle(t *testing.T) {
	if os.Getenv("SYSWARDEN_SSH_ISOLATED_VM_ORACLE_TEST") != "1" {
		t.Skip("requires isolated Debian AMD64 VM")
	}
	requireSSHIsolatedSystemdFixture(t)
	root, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	qualified, err := pinSSHQualifiedBuild(t.Context(), root, 0)
	if err != nil {
		t.Fatal("qualified vendor build custody", err)
	}
	defer func() {
		if err := qualified.Close(); err != nil {
			t.Error(err)
		}
	}()
	inventory, err := OpenInventory()
	if err != nil {
		t.Fatal(err)
	}
	defer inventory.Close()
	target, err := bindSSHSystemdTargetWithBuild(t.Context(), inventory.Recheck, nil, qualified)
	if target != nil {
		defer target.Close()
	}
	if err != nil {
		var environment *sshQualifiedEnvironmentError
		if errors.As(err, &environment) {
			t.Log("private isolated environment field names", environment.fields)
		}
		t.Fatal("qualified retained process and source inputs", err)
	}
	if err := target.check(); err != nil {
		t.Fatal("qualified target check", err)
	}
	t.Log("exact stock executable, helpers, loader, libraries, loader inputs and retained libc environment qualified without dispatch")
}
