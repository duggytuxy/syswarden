//go:build linux

package system

import (
	"context"
	"crypto/sha1" // #nosec G505 -- inert native checksum fixture
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Exact stock Alpine bytes retained verbatim as external test inputs.
const activationDormantCronFixtureDefinition = "#!/sbin/openrc-run\n\nname=\"busybox $RC_SVCNAME\"\ncommand=\"/usr/sbin/$SVCNAME\"\npidfile=\"/run/$RC_SVCNAME.pid\"\ncommand_args=\"$CRON_OPTS -f\"\ncommand_background=true\n\ndepend() {\n\tneed localmount\n\tneed logger\n}\n"
const activationDormantCronFixtureConfiguration = "# enter the cron options\nCRON_OPTS=\"-c /etc/crontabs\"\n"

func activationOpenRCDormantCronFixture(t *testing.T, version string) (nativeOpenRCObserver, nativeOpenRCCoreObserver, nativeOpenRCCoreObserver) {
	t.Helper()
	host, core, cronie := activationOpenRCFixture(t)
	database := string(activationOpenRCReadFixture(t, host, "lib/apk/db/installed"))
	for _, item := range []struct {
		name, content string
		mode          os.FileMode
	}{
		{"etc/init.d/crond", activationDormantCronFixtureDefinition, 0755},
		{"etc/conf.d/crond", activationDormantCronFixtureConfiguration, 0644},
	} {
		nativeOpenRCWrite(t, host, item.name, item.content, item.mode)
		sum := sha1.Sum([]byte(item.content)) // #nosec G401 -- native checksum fixture
		database += "P:busybox-openrc\nV:" + version + "\nF:" + filepath.ToSlash(filepath.Dir(item.name)) + "\nR:" + filepath.Base(item.name) + "\nZ:Q1" + base64.StdEncoding.EncodeToString(sum[:]) + "\n\n"
	}
	nativeOpenRCWrite(t, host, "lib/apk/db/installed", database, 0644)
	return host, core, cronie
}

func TestActivationOpenRCStockDormantCronReview(t *testing.T) {
	for _, version := range []string{"1.37.0-r20", "1.37.0-r31"} {
		t.Run(version, func(t *testing.T) {
			host, core, cronie := activationOpenRCDormantCronFixture(t, version)
			t.Setenv("PATH", t.TempDir())
			nativeOpenRCWrite(t, host, "etc/cron.d/administrator", "17 * * * * root /administrator-job\n", 0600)
			before := activationOpenRCReadFixture(t, host, "etc/cron.d/administrator")
			result, err := observeActivationOpenRCWith(t.Context(), "keep", host, core, cronie)
			if err != nil {
				t.Fatal(err)
			}
			wanted := activationHostService{Name: "crond", Load: "loaded", Active: "inactive", Enabled: "disabled"}
			if result.ProofSHA256 == "" || len(result.Services) != 4 || result.Services[2] != wanted || result.Scheduler.Unit != "cronie" {
				t.Fatalf("dormant service and actual Cronie provider evidence differ: %#v", result)
			}
			again, err := observeActivationOpenRCWith(t.Context(), "keep", host, core, cronie)
			if err != nil || !reflect.DeepEqual(result, again) || !reflect.DeepEqual(before, activationOpenRCReadFixture(t, host, "etc/cron.d/administrator")) {
				t.Fatal("stable evidence or administrator schedule changed", err)
			}
			review, err := captureActivationHostWith(t.Context(), func(context.Context) (activationHostState, error) {
				return activationHostState{Manager: "openrc", Backend: "keep", Services: result.Services, PlatformProofSHA256: result.ProofSHA256}, nil
			})
			if err != nil || !strings.Contains(strings.Join(review.Summary(), "\n"), "crond: load=loaded, active=inactive, enablement=disabled.") {
				t.Fatal("operator review omits retained dormant service", err)
			}
		})
	}
}

func TestActivationOpenRCStockDormantCronAlongsideIPTables(t *testing.T) {
	host, core, cronie := activationOpenRCIPTablesFixture(t)
	cronHost, _, _ := activationOpenRCDormantCronFixture(t, "1.37.0-r20")
	for _, name := range []string{"etc/init.d/crond", "etc/conf.d/crond"} {
		mode := os.FileMode(0755)
		if strings.HasPrefix(name, "etc/conf.d/") {
			mode = 0644
		}
		nativeOpenRCWrite(t, host, name, string(activationOpenRCReadFixture(t, cronHost, name)), mode)
	}
	database := string(activationOpenRCReadFixture(t, host, "lib/apk/db/installed"))
	for _, record := range strings.Split(string(activationOpenRCReadFixture(t, cronHost, "lib/apk/db/installed")), "\n\n") {
		if strings.HasPrefix(record, "P:busybox-openrc\n") {
			database += record + "\n\n"
		}
	}
	nativeOpenRCWrite(t, host, "lib/apk/db/installed", database, 0644)
	result, err := observeActivationOpenRCWith(t.Context(), "keep", host, core, cronie)
	if err != nil || len(result.Services) != 6 || result.Services[4].Name != "crond" || result.Scheduler.Unit != "cronie" {
		t.Fatalf("joint stock coexistence failed: %#v, %v", result, err)
	}
}

func TestActivationOpenRCStockDormantCronRefusals(t *testing.T) {
	for _, kind := range []string{
		"nft-backend", "started", "enabled", "starting", "scheduled", "stopped", "daemon", "options", "pidfile", "pidfile-link",
		"local-override", "definition", "native-authenticated-custom-definition", "configuration", "definition-mode", "configuration-mode", "symlink", "hardlink", "writable-parent",
		"init-variant", "configuration-variant", "runlevel-variant", "runtime-variant", "definition-alias", "runlevel-alias", "root-runlevel-alias", "root-runtime-alias", "indirect-alias", "dangling-alias", "cyclic-alias",
		"owner", "duplicate", "version-drift", "version-disagreement", "daemon-owner", "daemon-checksum", "dcron", "cronie-process-refusal",
		"orphan-configuration", "orphan-local-override", "orphan-pidfile", "orphan-started", "orphan-daemon", "orphan-options", "orphan-init-variant", "orphan-runtime-variant", "orphan-definition-alias",
	} {
		t.Run(kind, func(t *testing.T) {
			host, core, cronie := activationOpenRCDormantCronFixture(t, "1.37.0-r20")
			backend := "keep"
			database := string(activationOpenRCReadFixture(t, host, "lib/apk/db/installed"))
			remove := func(name string) {
				t.Helper()
				if err := os.Remove(filepath.Join(host.root, name)); err != nil {
					t.Fatal(err)
				}
			}
			fixtureKind := kind
			if strings.HasPrefix(kind, "orphan-") {
				remove("etc/init.d/crond")
				fixtureKind = strings.TrimPrefix(kind, "orphan-")
				if fixtureKind != "configuration" {
					remove("etc/conf.d/crond")
				}
			}
			switch fixtureKind {
			case "nft-backend":
				backend = "nftables"
			case "started", "starting", "stopped":
				nativeOpenRCLink(t, host, "run/openrc/"+fixtureKind+"/crond", "/etc/init.d/crond")
			case "enabled":
				nativeOpenRCLink(t, host, "etc/runlevels/default/crond", "/etc/init.d/crond")
			case "scheduled":
				nativeOpenRCLink(t, host, "run/openrc/scheduled/localmount/crond", "/etc/init.d/crond")
			case "daemon", "options":
				directory := "daemons"
				if fixtureKind == "options" {
					directory = "options"
				}
				nativeOpenRCWrite(t, host, "run/openrc/"+directory+"/crond/001", "retained state", 0644)
			case "pidfile":
				nativeOpenRCWrite(t, host, "run/crond.pid", "42\n", 0644)
			case "pidfile-link":
				nativeOpenRCLink(t, host, "run/crond.pid", "missing")
			case "local-override":
				nativeOpenRCWrite(t, host, "usr/local/etc/init.d/crond", activationDormantCronFixtureDefinition, 0755)
			case "definition", "native-authenticated-custom-definition":
				changed := "#!/sbin/openrc-run\nprintf executed > sentinel\n"
				nativeOpenRCWrite(t, host, "etc/init.d/crond", changed, 0755)
				if kind == "native-authenticated-custom-definition" {
					oldSum := sha1.Sum([]byte(activationDormantCronFixtureDefinition)) // #nosec G401 -- checksum fixture
					newSum := sha1.Sum([]byte(changed))                                // #nosec G401 -- checksum fixture
					database = strings.Replace(database, "Z:Q1"+base64.StdEncoding.EncodeToString(oldSum[:]), "Z:Q1"+base64.StdEncoding.EncodeToString(newSum[:]), 1)
					nativeOpenRCWrite(t, host, "lib/apk/db/installed", database, 0644)
				}
			case "configuration":
				nativeOpenRCWrite(t, host, "etc/conf.d/crond", activationDormantCronFixtureConfiguration+"CRON_OPTS=changed\n", 0644)
			case "definition-mode":
				nativeOpenRCWrite(t, host, "etc/init.d/crond", activationDormantCronFixtureDefinition, 0644)
			case "configuration-mode":
				nativeOpenRCWrite(t, host, "etc/conf.d/crond", activationDormantCronFixtureConfiguration, 0755)
			case "symlink":
				remove("etc/init.d/crond")
				nativeOpenRCLink(t, host, "etc/init.d/crond", "cronie")
			case "hardlink":
				if err := os.Link(filepath.Join(host.root, "etc/init.d/crond"), filepath.Join(host.root, "etc/init.d/alternate")); err != nil {
					t.Fatal(err)
				}
			case "writable-parent":
				if err := os.Chmod(filepath.Join(host.root, "etc/conf.d"), 0777); err != nil { // #nosec G302 -- refusal fixture
					t.Fatal(err)
				}
			case "init-variant":
				nativeOpenRCWrite(t, host, "etc/init.d/crond.custom", activationDormantCronFixtureDefinition, 0755)
			case "configuration-variant":
				nativeOpenRCWrite(t, host, "etc/conf.d/crond.default", "# custom\n", 0644)
			case "runlevel-variant":
				nativeOpenRCLink(t, host, "etc/runlevels/default/crond.custom", "/etc/init.d/crond")
			case "runtime-variant":
				nativeOpenRCLink(t, host, "run/openrc/started/crond.custom", "/etc/init.d/crond")
			case "definition-alias":
				nativeOpenRCLink(t, host, "etc/init.d/alternate", "crond")
			case "runlevel-alias":
				nativeOpenRCLink(t, host, "etc/runlevels/default/alternate", "/etc/init.d/crond")
			case "root-runlevel-alias":
				nativeOpenRCLink(t, host, "etc/runlevels/alternate", "/etc/init.d/crond")
			case "root-runtime-alias":
				nativeOpenRCLink(t, host, "run/openrc/alternate", "/etc/init.d/crond")
			case "indirect-alias":
				nativeOpenRCLink(t, host, "opt/admin/alternate", "/etc/init.d/crond")
				nativeOpenRCLink(t, host, "etc/init.d/alternate", "/opt/admin/alternate")
			case "dangling-alias":
				nativeOpenRCLink(t, host, "etc/init.d/alternate", "/opt/admin/missing")
			case "cyclic-alias":
				nativeOpenRCLink(t, host, "etc/init.d/alternate", "alternate")
			case "owner":
				nativeOpenRCWrite(t, host, "lib/apk/db/installed", strings.ReplaceAll(database, "P:busybox-openrc\n", "P:administrator\n"), 0644)
			case "duplicate":
				nativeOpenRCWrite(t, host, "lib/apk/db/installed", database+database, 0644)
			case "version-drift":
				nativeOpenRCWrite(t, host, "lib/apk/db/installed", strings.ReplaceAll(database, "V:1.37.0-r20\n", "V:1.37.0-r21\n"), 0644)
			case "version-disagreement":
				nativeOpenRCWrite(t, host, "lib/apk/db/installed", strings.Replace(database, "V:1.37.0-r20\n", "V:1.37.0-r31\n", 1), 0644)
			case "daemon-owner":
				nativeOpenRCWrite(t, host, "lib/apk/db/installed", strings.Replace(database, "P:cronie\n", "P:busybox\n", 1), 0644)
			case "daemon-checksum":
				nativeOpenRCWrite(t, host, "usr/sbin/crond", "unattested daemon", 0755)
			case "dcron":
				nativeOpenRCWrite(t, host, "etc/init.d/dcron", activationDormantCronFixtureDefinition, 0755)
			case "cronie-process-refusal":
				cronie = func(*nativeOpenRCRead) (string, error) { return "", errors.New("actual provider process refused") }
			}
			if _, err := observeActivationOpenRCWith(t.Context(), backend, host, core, cronie); err == nil {
				t.Fatal("unsupported dormant scheduler state accepted")
			}
			if _, err := os.Lstat(filepath.Join(host.root, "sentinel")); !os.IsNotExist(err) {
				t.Fatal("dormant scheduler script was executed", err)
			}
		})
	}
}

func TestActivationOpenRCStockDormantCronChangedBetweenCaptures(t *testing.T) {
	host, core, _ := activationOpenRCDormantCronFixture(t, "1.37.0-r20")
	calls := 0
	cronie := func(*nativeOpenRCRead) (string, error) {
		calls++
		if calls == 1 {
			name := filepath.Join(host.root, "etc/conf.d/crond")
			if err := os.Rename(name, name+".previous"); err != nil {
				t.Fatal(err)
			}
			nativeOpenRCWrite(t, host, "etc/conf.d/crond", activationDormantCronFixtureConfiguration, 0644)
			if err := os.Remove(name + ".previous"); err != nil {
				t.Fatal(err)
			}
		}
		return "42:100:/usr/sbin/crond:-n", nil
	}
	if _, err := observeActivationOpenRCWith(t.Context(), "keep", host, core, cronie); err == nil || !strings.Contains(err.Error(), "changed during observation") {
		t.Fatal("identical-byte dormant service inode replacement accepted", err)
	}
}

func TestActivationOpenRCStockDormantCronRequiresProviderInode(t *testing.T) {
	for _, different := range []bool{false, true} {
		name := "same-inode"
		if different {
			name = "different-inode-same-bytes"
		}
		t.Run(name, func(t *testing.T) {
			host, core, _ := activationOpenRCDormantCronFixture(t, "1.37.0-r20")
			procPath := t.TempDir()
			process := filepath.Join(procPath, "42")
			if err := os.Mkdir(process, 0700); err != nil {
				t.Fatal(err)
			}
			expected := filepath.Join(host.root, "usr/sbin/crond")
			if err := os.Symlink(expected, filepath.Join(process, "exe")); err != nil {
				t.Fatal(err)
			}
			uid := strconv.FormatUint(uint64(host.uid), 10)
			for file, content := range map[string]string{
				"stat": nativeOpenRCProcStat("42", "S", "100"), "cmdline": expected + "\x00-n\x00",
				"status": "Uid:\t" + strings.Join([]string{uid, uid, uid, uid}, "\t") + "\n",
			} {
				if err := os.WriteFile(filepath.Join(process, file), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			other := filepath.Join(t.TempDir(), "same-byte-daemon")
			if err := os.WriteFile(other, activationOpenRCReadFixture(t, host, "usr/sbin/crond"), 0755); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			if err := os.Chmod(other, 0755); err != nil { // #nosec G302 -- exact executable-mode fixture
				t.Fatal(err)
			}
			foreign, err := os.Stat(other)
			if err != nil {
				t.Fatal(err)
			}
			proc, err := os.OpenRoot(procPath)
			if err != nil {
				t.Fatal(err)
			}
			defer proc.Close()
			cronie := func(r *nativeOpenRCRead) (string, error) {
				// Supply two otherwise equal attested executable identities to the
				// real process observer. Restore the captured proof afterwards so
				// the outer two-pass comparison cannot mask a missing inode guard.
				original := r.proofs["usr/sbin/crond"]
				if different {
					replaced := original
					replaced.identity = foreign
					r.proofs["usr/sbin/crond"] = replaced
				}
				proof, err := observeActivationCronieAt(r, proc, expected)
				r.proofs["usr/sbin/crond"] = original
				return proof, err
			}
			_, err = observeActivationOpenRCWith(t.Context(), "keep", host, core, cronie)
			if different && (err == nil || !strings.Contains(err.Error(), "attested installed inode")) {
				t.Fatal("name and bytes substituted for native provider inode authority", err)
			}
			if !different && err != nil {
				t.Fatal("actual attested provider rejected", err)
			}
		})
	}
}
