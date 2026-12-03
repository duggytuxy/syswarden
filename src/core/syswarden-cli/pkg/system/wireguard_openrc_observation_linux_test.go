//go:build linux

package system

import (
	"os"
	"path/filepath"
	"testing"
)

func inactiveOpenRCWireGuardFixture(t *testing.T) nativeOpenRCObserver {
	t.Helper()
	paths, _, _, _ := openRCWireGuardFixture(t)
	host := nativeOpenRCObserver{root: paths.root, uid: paths.expectedUID, gid: paths.expectedGID}
	for _, directory := range []string{"etc/conf.d", "etc/runlevels/default", "run/openrc/started"} {
		if err := os.MkdirAll(filepath.Join(host.root, directory), 0700); err != nil {
			t.Fatal(err)
		}
	}
	nativeOpenRCWrite(t, host, "etc/rc.conf", "# Inert distribution configuration\n", 0644)
	nativeOpenRCWrite(t, host, "run/openrc/softlevel", "default\n", 0644)
	return host
}

func TestInactiveOpenRCWireGuardObservationDoesNotExecuteProvider(t *testing.T) {
	host := inactiveOpenRCWireGuardFixture(t)
	// The installed provider fixture references /sbin/openrc-run, which does
	// not exist in this root. Observation reads it without executing it.
	first, err := captureInactiveOpenRCWireGuard(host)
	if err != nil {
		t.Fatal(err)
	}
	if err := inspectInactiveOpenRCWireGuard(host); err != nil {
		t.Fatal(err)
	}
	second, err := captureInactiveOpenRCWireGuard(host)
	if err != nil || !sameNativeOpenRCProofs(first, second) {
		t.Fatal("read-only inspection changed or lost its complete inputs", err)
	}
	// Another instance's configuration does not control this instance.
	nativeOpenRCWrite(t, host, "etc/conf.d/wg-quick.operator", "exit 77\n", 0600)
	if err := inspectInactiveOpenRCWireGuard(host); err != nil {
		t.Fatal("unrelated instance configuration was treated as product state", err)
	}
}

func TestInactiveOpenRCWireGuardObservationRejectsUncertainState(t *testing.T) {
	tests := map[string]func(*testing.T, nativeOpenRCObserver){
		"active": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCLink(t, h, "run/openrc/started/"+ownedOpenRCWireGuardService, "/etc/init.d/"+ownedOpenRCWireGuardService)
		},
		"starting": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "run/openrc/starting/"+ownedOpenRCWireGuardService, "", 0600)
		},
		"enabled": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCLink(t, h, "etc/runlevels/default/"+ownedOpenRCWireGuardService, "/etc/init.d/"+ownedOpenRCWireGuardService)
		},
		"queued": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "run/openrc/scheduled/net/"+ownedOpenRCWireGuardService, "", 0600)
		},
		"retained daemon": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "run/openrc/daemons/"+ownedOpenRCWireGuardService+"/001", "pid=123\n", 0600)
		},
		"retained options": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "run/openrc/options/"+ownedOpenRCWireGuardService+"/command", "/bin/false\n", 0600)
		},
		"instance override": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "etc/conf.d/"+ownedOpenRCWireGuardService, "exit 0\n", 0600)
		},
		"runlevel override": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "etc/conf.d/"+ownedOpenRCWireGuardService+".default", "exit 0\n", 0600)
		},
		"family runlevel override": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "etc/conf.d/wg-quick.default", "exit 0\n", 0600)
		},
		"family override": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "etc/conf.d/wg-quick", "exit 0\n", 0600)
		},
		"provider changed": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "etc/init.d/wg-quick", "#!/bin/sh\nexit 0\n", 0755)
		},
		"global shell": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "etc/rc.conf", "touch /must-not-exist\n", 0600)
		},
		"shutdown": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "run/openrc/softlevel", "shutdown\n", 0644)
		},
		"runlevel alias": func(t *testing.T, h nativeOpenRCObserver) { nativeOpenRCLink(t, h, "etc/runlevels/alias", "default") },
		"alternative provider": func(t *testing.T, h nativeOpenRCObserver) {
			nativeOpenRCWrite(t, h, "usr/local/etc/init.d/wg-quick", "#!/bin/sh\nexit 0\n", 0755)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			host := inactiveOpenRCWireGuardFixture(t)
			mutate(t, host)
			if err := inspectInactiveOpenRCWireGuard(host); err == nil {
				t.Fatal("uncertain service state was accepted as inactive and disabled")
			}
		})
	}
}

func TestInactiveOpenRCWireGuardProofRejectsReplacement(t *testing.T) {
	host := inactiveOpenRCWireGuardFixture(t)
	first, err := captureInactiveOpenRCWireGuard(host)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(host.root, "etc/rc.conf"), filepath.Join(host.root, "etc/rc.conf.saved")); err != nil {
		t.Fatal(err)
	}
	nativeOpenRCWrite(t, host, "etc/rc.conf", "# Inert distribution configuration\n", 0644)
	second, err := captureInactiveOpenRCWireGuard(host)
	if err != nil {
		t.Fatal(err)
	}
	if sameNativeOpenRCProofs(first, second) {
		t.Fatal("same-content replacement retained service authority")
	}
}
