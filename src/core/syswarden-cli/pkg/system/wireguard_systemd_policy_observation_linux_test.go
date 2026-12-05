//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syswarden-cli/pkg/wireguardstate"
	"testing"
)

func systemdPolicyPropertyFixture() map[string]string {
	values := map[string]string{}
	for _, key := range strings.Split(systemdPolicyProperties, ",") {
		values[key] = ""
	}
	for key, value := range map[string]string{"Id": systemdPolicyUnit, "Names": systemdPolicyUnit, "LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead", "UnitFileState": "disabled", "FragmentPath": "/usr/lib/systemd/system/wg-quick@.service", "NeedDaemonReload": "no", "MainPID": "0", "ControlPID": "0", "Job": "", "ActiveEnterTimestampMonotonic": "0", "ActiveExitTimestampMonotonic": "0", "InactiveEnterTimestampMonotonic": "0", "InactiveExitTimestampMonotonic": "0"} {
		values[key] = value
	}
	return values
}
func systemdPolicyPropertyWire(values map[string]string) []byte {
	var out strings.Builder
	for _, key := range strings.Split(systemdPolicyProperties, ",") {
		if value, ok := values[key]; ok {
			out.WriteString(key + "=" + value + "\n")
		}
	}
	return []byte(out.String())
}
func TestSystemdPolicyObservationRefusesAmbiguousOrActiveManager(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"Id", "other.service"}, {"Names", systemdPolicyUnit + " alias.service"}, {"DropInPaths", "/etc/systemd/system/service.d/admin.conf"},
		{"LoadState", "not-found"}, {"LoadState", "error"}, {"ActiveState", "activating"}, {"ActiveState", "active"}, {"SubState", "running"}, {"UnitFileState", "enabled"}, {"UnitFileState", "enabled-runtime"},
		{"MainPID", "14"}, {"ControlPID", "14"}, {"Job", "14"}, {"Job", "0"}, {"NeedDaemonReload", "maybe"}, {"FragmentPath", "/run/systemd/transient/" + systemdPolicyUnit},
		{"WantedBy", "admin.service"}, {"RequiredBy", "admin.service"}, {"UpheldBy", "admin.service"}, {"BoundBy", "admin.service"}, {"TriggeredBy", "admin.timer"}, {"OnSuccessOf", "admin.service"}, {"OnFailureOf", "admin.service"},
		{"InvocationID", "not-an-id"}, {"ActiveEnterTimestampMonotonic", "-1"}, {"InactiveExitTimestampMonotonic", "00"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			values := systemdPolicyPropertyFixture()
			values[tc.key] = tc.value
			if _, err := parseSystemdPolicyProperties(systemdPolicyPropertyWire(values), wireguardstate.SystemdPolicyFenceSnapshot{}); err == nil {
				t.Fatal("unsafe manager state admitted")
			}
		})
	}
	for _, raw := range [][]byte{append(systemdPolicyPropertyWire(systemdPolicyPropertyFixture()), []byte("Job=0\n")...), append(systemdPolicyPropertyWire(systemdPolicyPropertyFixture()), []byte("Unknown=yes\n")...), []byte("LoadState=loaded\n")} {
		if _, err := parseSystemdPolicyProperties(raw, wireguardstate.SystemdPolicyFenceSnapshot{}); err == nil {
			t.Fatal("ambiguous property stream admitted")
		}
	}
}
func TestSystemdPolicyDiskMaskRequiresIndependentManagerAcknowledgement(t *testing.T) {
	values := systemdPolicyPropertyFixture()
	fence := wireguardstate.SystemdPolicyFenceSnapshot{Published: true}
	values["UnitFileState"] = "masked"
	values["NeedDaemonReload"] = "yes"
	observed, err := parseSystemdPolicyProperties(systemdPolicyPropertyWire(values), fence)
	if err != nil || observed["LoadState"] != "loaded" {
		t.Fatal("published mask confused with acknowledged mask", err)
	}
	values["LoadState"] = "masked"
	values["FragmentPath"] = wireguardstate.SystemdPolicyFencePath
	values["NeedDaemonReload"] = "no"
	if _, err := parseSystemdPolicyProperties(systemdPolicyPropertyWire(values), fence); err != nil {
		t.Fatal(err)
	}
	if _, err := parseSystemdPolicyProperties(systemdPolicyPropertyWire(values), wireguardstate.SystemdPolicyFenceSnapshot{}); err == nil {
		t.Fatal("administrator mask adopted without exact product lineage")
	}
}
func TestSystemdPolicyLookupRefusesUnknownRootsAndAliases(t *testing.T) {
	for _, raw := range []string{"/etc/systemd/system /tmp/units /usr/lib/systemd/system\n", "/etc/systemd/system /usr/lib/systemd/system /etc/systemd/system\n", "/etc/systemd/system\n", "/etc/systemd/system\t/usr/lib/systemd/system\n", "/etc/systemd/system  /usr/lib/systemd/system\n"} {
		if _, err := parseSystemdPolicyLookupPaths([]byte(raw)); err == nil {
			t.Fatal("unreviewed lookup accepted", raw)
		}
	}
	if _, err := parseSystemdPolicyLookupPaths([]byte("/etc/systemd/system /usr/lib/systemd/system\n")); err != nil {
		t.Fatal(err)
	}
}
func TestSystemdPolicyInputCustodyRefusesOverridesAndPreservesUnrelatedUnits(t *testing.T) {
	for _, variant := range []string{"clean", "shared-dropin", "instance-dropin", "shadow-template", "enabled-instance", "symlink-template", "hardlink-tool"} {
		t.Run(variant, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range []string{"etc/systemd/system", "run/systemd/system", "usr/lib/systemd/system", "usr/bin"} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			}
			for _, file := range []string{"usr/lib/systemd/system/wg-quick@.service", "usr/bin/wg-quick", "usr/bin/systemctl", "etc/systemd/system/administrator.service"} {
				if err := os.WriteFile(filepath.Join(root, file), []byte("retained fixture\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			add := func(name string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, name), []byte("administrator entry\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch variant {
			case "shared-dropin":
				add("etc/systemd/system/service.d/admin.conf")
			case "instance-dropin":
				add("etc/systemd/system/" + systemdPolicyUnit + ".d/admin.conf")
			case "shadow-template":
				add("run/systemd/system/wg-quick@.service")
			case "enabled-instance":
				add("etc/systemd/system/multi-user.target.wants/" + systemdPolicyUnit)
			case "symlink-template":
				if cleanupErr := os.Remove(filepath.Join(root, "usr/lib/systemd/system/wg-quick@.service")); cleanupErr != nil {
					t.Error("private fixture cleanup:", cleanupErr)
				}
				if err := os.Symlink("/etc/passwd", filepath.Join(root, "usr/lib/systemd/system/wg-quick@.service")); err != nil {
					t.Fatal(err)
				}
			case "hardlink-tool":
				if err := os.Link(filepath.Join(root, "usr/bin/systemctl"), filepath.Join(root, "usr/bin/other")); err != nil {
					t.Fatal(err)
				}
			}
			host := systemdPolicyHost{files: nativeOpenRCObserver{root: root, uid: uint32(os.Getuid()), gid: uint32(os.Getgid())}} // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			fence, err := wireguardstate.InspectSystemdPolicyFence(root, host.files.uid, host.files.gid)
			if err != nil {
				t.Fatal(err)
			}
			_, err = captureSystemdPolicyInputs(host, []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system"}, fence)
			if (err == nil) != (variant == "clean") {
				t.Fatal("unexpected custody result", err)
			}
			content, err := os.ReadFile(filepath.Join(root, "etc/systemd/system/administrator.service")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil || string(content) != "retained fixture\n" {
				t.Fatal("administrator unit changed", err)
			}
		})
	}
}
func TestSystemdPolicyReloadUsesSeparatePreAndPostObservation(t *testing.T) {
	for _, fail := range []string{"none", "before", "reload", "after"} {
		t.Run(fail, func(t *testing.T) {
			var calls []string
			sentinel := errors.New("injected boundary refusal")
			step := func(name string) error {
				calls = append(calls, name)
				if fail == name {
					return sentinel
				}
				return nil
			}
			err := reloadSystemdPolicyManager(t.Context(), func() error { return step("before") }, func() error { return step("after") }, func(context.Context) error { return step("reload") })
			expected := []string{"before", "reload", "after"}
			if fail == "before" {
				expected = expected[:1]
			} else if fail == "reload" {
				expected = expected[:2]
			}
			if !reflect.DeepEqual(calls, expected) || (err == nil) != (fail == "none") {
				t.Fatal("reload authority crossed a failed boundary", calls, err)
			}
		})
	}
}

func TestSystemdPolicyInactiveAgainCannotReplaceReviewedActivity(t *testing.T) {
	paths := []string{"/etc/systemd/system", "/usr/lib/systemd/system"}
	before := systemdPolicyPropertyFixture()
	for _, key := range []string{"InvocationID", "ActiveEnterTimestampMonotonic", "ActiveExitTimestampMonotonic", "InactiveEnterTimestampMonotonic", "InactiveExitTimestampMonotonic"} {
		after := systemdPolicyPropertyFixture()
		after[key] = "42"
		if key == "InvocationID" {
			after[key] = strings.Repeat("a", 32)
		}
		if _, err := parseSystemdPolicyProperties(systemdPolicyPropertyWire(after), wireguardstate.SystemdPolicyFenceSnapshot{}); err != nil {
			t.Fatal("valid inactive observation fixture", err)
		}
		if err := sameSystemdPolicyActivity(before, after, paths, paths); err == nil {
			t.Fatal("inactive-again state erased activity", key)
		}
	}
	if err := sameSystemdPolicyActivity(before, before, paths, []string{paths[1], paths[0]}); err == nil {
		t.Fatal("lookup reordering was silently adopted")
	}
	if err := sameSystemdPolicyActivity(before, before, paths, paths); err != nil {
		t.Fatal(err)
	}
}
