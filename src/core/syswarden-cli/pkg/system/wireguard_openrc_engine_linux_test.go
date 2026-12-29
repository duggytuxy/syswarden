//go:build linux

package system

import (
	"crypto/sha1" // #nosec G505 -- SHA-1 reproduces the APK native checksum format for synthetic fixtures; it is not an authentication or trust decision.
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openRCPolicyEngineFixture(t *testing.T, h nativeOpenRCObserver) {
	t.Helper()
	paths := []string{"sbin/openrc-run", "sbin/rc-service", "usr/lib/librc.so.1", "usr/lib/libeinfo.so.1"}
	for _, name := range []string{"openrc-run.sh", "functions.sh", "rc-functions.sh", "rc-cgroup.sh", "runit.sh", "s6.sh", "start-stop-daemon.sh", "supervise-daemon.sh"} {
		paths = append(paths, "usr/libexec/rc/sh/"+name)
	}
	record := "P:openrc\nV:0.63.2-r0\nA:x86_64\n"
	for _, name := range paths {
		contents := "synthetic never-executed native engine input " + name + "\n"
		nativeOpenRCWrite(t, h, name, contents, 0755)
		digest := sha1.Sum([]byte(contents)) // #nosec G401 -- SHA-1 reproduces the APK native checksum format for synthetic fixtures; it is not an authentication or trust decision.
		record += fmt.Sprintf("F:%s\nR:%s\na:0:0:755\nZ:Q1%s\n", filepath.Dir(name), filepath.Base(name), base64.StdEncoding.EncodeToString(digest[:]))
	}
	name := filepath.Join(h.root, "lib/apk/db/installed")
	previous, err := os.ReadFile(name) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	nativeOpenRCWrite(t, h, "lib/apk/db/installed", strings.TrimRight(string(previous), "\n")+"\n\n"+record+"\n", 0644)
}

func TestOpenRCPolicyEngineRefusesChangedNativeInputs(t *testing.T) {
	for _, kind := range []string{"binary", "sourced-script", "library", "mode", "duplicate", "missing", "unsafe-checksum", "unknown-engine", "duplicate-version", "wrong-architecture"} {
		t.Run(kind, func(t *testing.T) {
			host, files := openRCWireGuardMutexFixture(t)
			if _, _, _, err := inspectOpenRCPolicyHost(t.Context(), host); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "binary":
				nativeOpenRCWrite(t, host, "sbin/openrc-run", "replacement engine\n", 0755)
			case "sourced-script":
				nativeOpenRCWrite(t, host, "usr/libexec/rc/sh/openrc-run.sh", "replacement shell\n", 0755)
			case "library":
				nativeOpenRCWrite(t, host, "usr/lib/librc.so.1", "replacement library\n", 0755)
			case "mode":
				if err := files.Chmod("sbin/openrc-run", 0644); err != nil { // #nosec G302 -- [0644] Remove execution from the OpenRC engine to test changed native metadata.
					t.Fatal(err)
				}
			case "missing":
				if err := files.Remove("usr/libexec/rc/sh/rc-functions.sh"); err != nil {
					t.Fatal(err)
				}
			default:
				raw, err := files.ReadFile("lib/apk/db/installed")
				if err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "duplicate":
					raw = append(raw, []byte("\nP:openrc\nV:0.63.2-r0\n\n")...)
				case "unknown-engine":
					raw = []byte(strings.Replace(string(raw), "V:0.63.2-r0", "V:0.64.0-r0", 1))
				case "duplicate-version":
					raw = []byte(strings.Replace(string(raw), "V:0.63.2-r0", "V:0.63.2-r0\nV:0.62.6-r0", 1))
				case "wrong-architecture":
					raw = []byte(strings.Replace(string(raw), "V:0.63.2-r0\nA:x86_64", "V:0.63.2-r0\nA:unknown", 1))
				default:
					raw = []byte(strings.Replace(string(raw), "Z:Q1", "Z:Q2", 1))
				}
				if err := files.WriteFile("lib/apk/db/installed", raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, _, err := inspectOpenRCPolicyHost(t.Context(), host); err == nil {
				t.Fatal("unsafe engine accepted", kind)
			}
		})
	}
}
