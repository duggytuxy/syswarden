//go:build linux

package system

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func nativeUpdateUnitFixture(t *testing.T) (nativeOpenRCObserver, *nativeUpdatePreparation, map[string]string, string) {
	t.Helper()
	host, _, _ := activationOpenRCFixture(t)
	fragment := "/etc/systemd/system/syswarden-core.service"
	dropin := "/usr/lib/systemd/system/syswarden-core.service.d/10-syswarden-socket-ownership.conf"
	nativeOpenRCWrite(t, host, strings.TrimPrefix(fragment, "/"), "[Service]\nExecStart=/opt/syswarden/bin/syswarden-core\n", 0644)
	nativeOpenRCWrite(t, host, strings.TrimPrefix(dropin, "/"), "[Service]\nReadWritePaths=/run\n", 0644)
	member := nativeUpdateMember{Path: strings.TrimPrefix(dropin, "/"), Kind: "file", Mode: 0644, Size: int64(len("[Service]\nReadWritePaths=/run\n")), SHA256: apkTransitionDigest([]byte("[Service]\nReadWritePaths=/run\n"))}
	plan := nativeUpdatePairFixture()
	// Replace the earlier fixture's same-named placeholder with the exact file.
	plan.Source.Archive.Members = append(plan.Source.Archive.Members[:2], member)
	plan.Candidate.Archive.Members = append(plan.Candidate.Archive.Members[:2], member)
	return host, plan, map[string]string{"LoadState": "loaded", "FragmentPath": fragment, "DropInPaths": dropin}, dropin
}
func captureNativeUpdateUnitFixture(t *testing.T, host nativeOpenRCObserver, plan *nativeUpdatePreparation, values map[string]string) nativeUpdateUnitDefinition {
	t.Helper()
	root, err := os.OpenRoot(host.root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	reader := &nativeOpenRCRead{host: host, root: root, proofs: map[string]nativeOpenRCProof{}}
	result, err := captureNativeUpdateUnitDefinition(t.Context(), reader, plan, "syswarden-core.service", "ExecStart=original-command\n", values)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func TestNativeUpdateManagerReloadDebtRequiresIdenticalApprovedDefinition(t *testing.T) {
	host, plan, values, _ := nativeUpdateUnitFixture(t)
	definition := captureNativeUpdateUnitFixture(t, host, plan, values)
	original := nativeUpdateObservation{ServiceDefinitions: []nativeUpdateUnitDefinition{definition}}
	for _, change := range []string{"unchanged", "approved-pending", "preexisting-pending", "pending-before", "foreign-unit", "duplicate", "loaded-command", "disk-bytes", "unapproved-path"} {
		t.Run(change, func(t *testing.T) {
			old := original
			current := original
			current.ServiceDefinitions = append([]nativeUpdateUnitDefinition(nil), original.ServiceDefinitions...)
			after := true
			switch change {
			case "approved-pending":
				current.ServiceReloadPending = []string{"syswarden-core.service"}
			case "preexisting-pending":
				old.ServiceReloadPending = []string{"syswarden-core.service"}
			case "pending-before":
				current.ServiceReloadPending = []string{"syswarden-core.service"}
				after = false
			case "foreign-unit":
				current.ServiceReloadPending = []string{"cron.service"}
			case "duplicate":
				current.ServiceReloadPending = []string{"syswarden-core.service", "syswarden-core.service"}
			case "loaded-command":
				current.ServiceDefinitions[0].LoadedSHA256 = strings.Repeat("b", 64)
			case "disk-bytes":
				current.ServiceDefinitions[0].Parts = append([]nativeUpdateUnitPart(nil), definition.Parts...)
				current.ServiceDefinitions[0].Parts[0].SHA256 = strings.Repeat("b", 64)
			case "unapproved-path":
				current.ServiceReloadPending = []string{"syswarden-core.service"}
				old.ServiceDefinitions = nil
				current.ServiceDefinitions = nil
			}
			if err := attestNativeUpdateUnitEvidence(old, current, after); (err == nil) != (change == "unchanged" || change == "approved-pending") {
				t.Fatal("wrong reload debt decision", err)
			}
		})
	}
}
func TestNativeUpdateDiskDefinitionsPreserveForeignIdentityAndMembership(t *testing.T) {
	for _, change := range []string{"untouched", "identical-package-replacement", "administrator-replacement", "extra-dropin", "package-bytes"} {
		t.Run(change, func(t *testing.T) {
			host, plan, values, dropin := nativeUpdateUnitFixture(t)
			before := captureNativeUpdateUnitFixture(t, host, plan, values)
			selected := dropin
			if change == "administrator-replacement" {
				selected = values["FragmentPath"]
			}
			target := filepath.Join(host.root, strings.TrimPrefix(selected, "/"))
			switch change {
			case "identical-package-replacement", "administrator-replacement":
				raw := nativeUpdateUnitFixtureRead(t, host.root, selected)
				next := target + ".replacement"
				if err := os.WriteFile(next, raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(next, 0644); err != nil {
					t.Fatal(err)
				} // #nosec G302 -- Synthetic unit replacement preserves the original public unit mode.
				if err := os.Rename(next, target); err != nil {
					t.Fatal(err)
				}
			case "extra-dropin":
				nativeOpenRCWrite(t, host, strings.TrimPrefix(filepath.Dir(dropin), "/")+"/99-administrator.conf", "[Service]\nUser=administrator\n", 0644)
			case "package-bytes":
				nativeOpenRCWrite(t, host, strings.TrimPrefix(dropin, "/"), "[Service]\nReadWritePaths=/etc\n", 0644)
			}
			after := captureNativeUpdateUnitFixture(t, host, plan, values)
			equal := change == "untouched" || change == "identical-package-replacement"
			if reflect.DeepEqual(before, after) != equal {
				t.Fatal("wrong original disk-definition decision")
			}
		})
	}
}
func TestNativeUpdateUnitPropertyParserSeparatesReloadFromLoadedSettings(t *testing.T) {
	raw := "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nFragmentPath=/etc/systemd/system/syswarden-core.service\nDropInPaths=\nNeedDaemonReload=no\nExecStart=original\n"
	for _, key := range strings.Split(nativeUpdateUnitProperties, ",") {
		if !strings.Contains("\n"+raw, "\n"+key+"=") {
			raw += key + "=\n"
		}
	}
	_, before, pending, err := nativeUpdateUnitPropertiesRecord([]byte(raw))
	if err != nil || pending {
		t.Fatal(err)
	}
	_, after, pending, err := nativeUpdateUnitPropertiesRecord([]byte(strings.Replace(raw, "NeedDaemonReload=no", "NeedDaemonReload=yes", 1)))
	if err != nil || !pending || before != after {
		t.Fatal("loaded settings changed with pending marker", err)
	}
	for _, key := range strings.Split(nativeUpdateUnitProperties, ",") {
		lines := strings.Split(raw, "\n")
		var missing []string
		for _, line := range lines {
			if !strings.HasPrefix(line, key+"=") {
				missing = append(missing, line)
			}
		}
		if _, _, _, err := nativeUpdateUnitPropertiesRecord([]byte(strings.Join(missing, "\n"))); err == nil {
			t.Fatal("missing required service property accepted", key)
		}
	}
	for _, bad := range []string{raw + "ExecStart=other\n", strings.Replace(raw, "NeedDaemonReload=no", "NeedDaemonReload=unknown", 1), raw + "Unknown=1\n", strings.Replace(raw, "FragmentPath=/etc/systemd/system/syswarden-core.service\n", "", 1)} {
		if _, _, _, err := nativeUpdateUnitPropertiesRecord([]byte(bad)); err == nil {
			t.Fatal("ambiguous manager properties accepted")
		}
	}
	for _, bad := range []string{"/tmp/unit.service", "/etc/systemd/system/../foreign", "/etc/systemd/system/escaped\\x20name", "/etc/systemd/system/space name"} {
		if nativeUpdateUnitPath(bad) {
			t.Fatal("unreviewed manager path accepted")
		}
	}
}
func TestNativeUpdateServiceDefinitionWatchRetainsChangedThenRestoredEvidence(t *testing.T) {
	host, plan, values, _ := nativeUpdateUnitFixture(t)
	plan.Original.ServiceDefinitions = []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	monitor := &nativeUpdateMonitor{fd: fd, filters: map[int]map[string]bool{}}
	defer func() {
		if err := monitor.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := monitor.watchServiceDefinitionsAt(t.Context(), plan, true, host.root); err != nil {
		t.Fatal(err)
	}
	raw := nativeUpdateUnitFixtureRead(t, host.root, values["FragmentPath"])
	root, err := os.OpenRoot(host.root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	file, err := root.OpenFile(strings.TrimPrefix(values["FragmentPath"], "/"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	if _, err := file.WriteAt([]byte("changed"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt(raw, 0); err != nil {
		t.Fatal(err)
	}
	// The descriptor deliberately stays open: custody must see IN_MODIFY,
	// without relying on a later close event or the restored file contents.
	if err := monitor.Revalidate(t.Context()); err == nil {
		t.Fatal("changed-then-restored administrator definition accepted")
	}
	if err := monitor.Revalidate(t.Context()); err == nil {
		t.Fatal("draining old events restored mutation authority")
	}
}

func nativeUpdateUnitFixtureRead(t *testing.T, directory, name string) []byte {
	t.Helper()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	raw, err := root.ReadFile(strings.TrimPrefix(name, "/"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestNativeUpdateServiceAncestorWatchDoesNotGrantNamespaceReplacement(t *testing.T) {
	allowance := nativeUpdateWatchAllowance{ObservedNames: map[string]bool{"systemd": true}, ChildMetadata: map[string]bool{"systemd": true}, Metadata: true}
	for _, entry := range []struct {
		name     string
		mask     uint32
		accepted bool
	}{
		{"unrelated", unix.IN_CREATE, true}, {"systemd", unix.IN_ATTRIB | unix.IN_ISDIR, true},
		{"systemd", unix.IN_MOVED_FROM | unix.IN_ISDIR, false}, {"systemd", unix.IN_DELETE | unix.IN_ISDIR, false},
		{"", unix.IN_MOVE_SELF, false}, {"unrelated", unix.IN_Q_OVERFLOW, false},
	} {
		if allowance.accepts(entry.name, entry.mask) != entry.accepted {
			t.Fatal("wrong service ancestor event authority", entry)
		}
	}
}
func TestNativeUpdateServiceRecoveryGrantsNoPackageMutation(t *testing.T) {
	for _, upgrading := range []bool{false, true} {
		t.Run(map[bool]string{false: "recovery", true: "upgrade"}[upgrading], func(t *testing.T) {
			host, plan, values, dropin := nativeUpdateUnitFixture(t)
			plan.Original.ServiceDefinitions = []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}
			fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
			if err != nil {
				t.Fatal(err)
			}
			monitor := &nativeUpdateMonitor{fd: fd, filters: map[int]map[string]bool{}}
			defer func() {
				if err := monitor.Close(); err != nil {
					t.Error(err)
				}
			}()
			if err := monitor.watchServiceDefinitionsAt(t.Context(), plan, upgrading, host.root); err != nil {
				t.Fatal(err)
			}
			raw := nativeUpdateUnitFixtureRead(t, host.root, dropin)
			target := filepath.Join(host.root, strings.TrimPrefix(dropin, "/"))
			if err := os.WriteFile(target+".dpkg-new", raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(target+".dpkg-new", target); err != nil {
				t.Fatal(err)
			}
			if err := monitor.Revalidate(t.Context()); (err == nil) != upgrading {
				t.Fatal("wrong package replacement authority", err)
			}
		})
	}
}

func TestNativeUpdateServiceWatchCompletesSelectiveAncestorCoverage(t *testing.T) {
	host, plan, values, _ := nativeUpdateUnitFixture(t)
	plan.Original.ServiceDefinitions = []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	monitor := &nativeUpdateMonitor{fd: fd, filters: map[int]map[string]bool{}}
	defer func() {
		if err := monitor.Close(); err != nil {
			t.Error(err)
		}
	}()
	directory := filepath.Join(host.root, "etc/systemd/system")
	wd, err := unix.InotifyAddWatch(fd, directory, unix.IN_CREATE|unix.IN_ONLYDIR)
	if err != nil {
		t.Fatal(err)
	}
	monitor.filters[wd] = map[string]bool{"previously-protected.service": true}
	if err := monitor.watchServiceDefinitionsAt(t.Context(), plan, true, host.root); err != nil {
		t.Fatal(err)
	}
	nativeOpenRCWrite(t, host, "etc/systemd/system/new-unreviewed.service", "[Service]\nUser=administrator\n", 0644)
	if err := monitor.Revalidate(t.Context()); err == nil {
		t.Fatal("selective older watch omitted the complete service directory inventory")
	}
}
