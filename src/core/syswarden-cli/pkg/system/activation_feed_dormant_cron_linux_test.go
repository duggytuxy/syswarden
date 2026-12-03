//go:build linux

package system

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func feedCronieProcess(t *testing.T, fixture activationCroniePIDFixture) nativeOpenRCCoreObserver {
	t.Helper()
	return func(reader *nativeOpenRCRead) (string, error) {
		return observeActivationCronieAt(reader, fixture.proc, fixture.executable)
	}
}

func TestActivationCronReadinessStockDormantNestedStart(t *testing.T) {
	for _, version := range []string{"1.37.0-r20", "1.37.0-r31"} {
		t.Run(version, func(t *testing.T) {
			fixture := activationCroniePIDFileFixture(t, version)
			nativeOpenRCLink(t, fixture.host, "run/openrc/starting/syswarden-firewall", "/etc/init.d/syswarden-firewall")
			nativeOpenRCWrite(t, fixture.host, "run/openrc/rc.starting", "", 0600)
			t.Setenv("PATH", t.TempDir())
			t.Setenv("RC_SERVICE", "/etc/init.d/syswarden-firewall")
			t.Setenv("RC_SVCNAME", "syswarden-firewall")
			process := feedCronieProcess(t, fixture)
			if _, err := fixture.observe(t); err == nil {
				t.Fatal("full host observer did not demonstrate the nested loader boundary")
			}
			before := activationOpenRCReadFixture(t, fixture.host, "lib/apk/db/installed")
			state, proofs, err := captureActivationCronieProvider(t.Context(), "keep", fixture.host, process)
			if err != nil {
				t.Fatal("stock dormant cron readiness refused legitimate nested start", err)
			}
			want := []activationHostService{{Name: "crond", Load: "loaded", Active: "inactive", Enabled: "disabled"}}
			if !reflect.DeepEqual(state.Services, want) || state.Scheduler.Unit != "cronie" || proofs["cronie-daemon-pid-lock"].content == "" || proofs["cronie-process"].content == "" {
				t.Fatal("cron readiness lost stock, provider or held-kernel-lock proof", state)
			}
			assertActivationCronOnlyProductProofs(t, fixture.host, state, proofs)
			first, err := observeActivationCronieProvider(t.Context(), "keep", fixture.host, process)
			if err != nil || first.ProofSHA256 == "" {
				t.Fatal("stock dormant cron readiness lacks stable evidence", err)
			}
			second, err := observeActivationCronieProvider(t.Context(), "keep", fixture.host, process)
			if err != nil || !reflect.DeepEqual(first, second) || !reflect.DeepEqual(before, activationOpenRCReadFixture(t, fixture.host, "lib/apk/db/installed")) {
				t.Fatal("readiness changed package bytes or stable provider proof", err)
			}
		})
	}
}

func TestActivationCronReadinessStockDormantRefusals(t *testing.T) {
	for _, version := range []string{"1.37.0-r20", "1.37.0-r31"} {
		for _, kind := range []string{"recovery-scope", "nft-backend", "active", "enabled", "modified", "version", "owner", "variant", "alias", "orphan", "dcron", "pidfile", "descriptor", "lock", "foreign-lock", "generation", "daemon-inode"} {
			t.Run(version+"/"+kind, func(t *testing.T) {
				fixture := activationCroniePIDFileFixture(t, version)
				backend := "keep"
				write := func(name, value string) {
					t.Helper()
					if err := os.WriteFile(name, []byte(value), 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
						t.Fatal(err)
					}
				}
				switch kind {
				case "recovery-scope":
					backend = ""
				case "nft-backend":
					backend = "nftables"
				case "active":
					nativeOpenRCLink(t, fixture.host, "run/openrc/started/crond", "/etc/init.d/crond")
				case "enabled":
					nativeOpenRCLink(t, fixture.host, "etc/runlevels/default/crond", "/etc/init.d/crond")
				case "modified":
					nativeOpenRCWrite(t, fixture.host, "etc/conf.d/crond", "CRON_OPTS=changed\n", 0644)
				case "version", "owner":
					before := string(activationOpenRCReadFixture(t, fixture.host, "lib/apk/db/installed"))
					old, replacement := "V:"+version, "V:99.0-r0"
					if kind == "owner" {
						old, replacement = "P:busybox-openrc", "P:foreign"
					}
					nativeOpenRCWrite(t, fixture.host, "lib/apk/db/installed", strings.ReplaceAll(before, old, replacement), 0644)
				case "variant":
					nativeOpenRCWrite(t, fixture.host, "etc/conf.d/crond.default", "# custom\n", 0644)
				case "alias":
					nativeOpenRCLink(t, fixture.host, "run/openrc/foreign", "/etc/init.d/crond")
				case "orphan":
					if err := os.Remove(filepath.Join(fixture.host.root, "etc/init.d/crond")); err != nil {
						t.Fatal(err)
					}
				case "dcron":
					nativeOpenRCWrite(t, fixture.host, "etc/init.d/dcron", "#!/bin/sh\nexit 0\n", 0755)
				case "pidfile":
					nativeOpenRCWrite(t, fixture.host, "run/crond.pid", "41\n", 0644)
				case "descriptor":
					if err := os.Remove(fixture.descriptor); err != nil {
						t.Fatal(err)
					}
				case "lock":
					write(fixture.fdinfo, "pos:\t0\nflags:\t02100002\n")
				case "foreign-lock":
					wire, err := os.ReadFile(fixture.fdinfo)
					if err != nil {
						t.Fatal(err)
					}
					write(fixture.fdinfo, strings.Replace(string(wire), "WRITE 42 ", "WRITE 41 ", 1))
				case "generation":
					write(filepath.Join(fixture.process, "stat"), nativeOpenRCProcStat("42", "T", "100"))
				case "daemon-inode":
					if err := os.Rename(fixture.executable, fixture.executable+".original"); err != nil {
						t.Fatal(err)
					}
					nativeOpenRCWrite(t, fixture.host, "usr/sbin/crond", "foreign", 0755)
				}
				if _, err := observeActivationCronieProvider(t.Context(), backend, fixture.host, feedCronieProcess(t, fixture)); err == nil {
					t.Fatal("unsafe dormant service or live provider admitted")
				}
			})
		}
	}
}

func TestActivationCronReadinessStockDormantChangedProvider(t *testing.T) {
	for _, kind := range []string{"generation", "lock-lost"} {
		t.Run(kind, func(t *testing.T) {
			fixture := activationCroniePIDFileFixture(t, "1.37.0-r31")
			calls := 0
			_, err := observeActivationCronieProvider(t.Context(), "keep", fixture.host, func(reader *nativeOpenRCRead) (string, error) {
				proof, err := observeActivationCronieAt(reader, fixture.proc, fixture.executable)
				if err != nil {
					return "", err
				}
				calls++
				if calls == 1 {
					path, content := filepath.Join(fixture.process, "stat"), nativeOpenRCProcStat("42", "S", "101")
					if kind == "lock-lost" {
						path, content = fixture.fdinfo, "pos:\t0\n"
					}
					if err := os.WriteFile(path, []byte(content), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return proof, nil
			})
			if err == nil || calls < 1 {
				t.Fatal("changed provider proof was accepted", err)
			}
		})
	}
}

func TestActivationCronReadinessStockDormantRequiresLockProof(t *testing.T) {
	fixture := activationCroniePIDFileFixture(t, "1.37.0-r31")
	_, err := observeActivationCronieProvider(t.Context(), "keep", fixture.host, func(*nativeOpenRCRead) (string, error) {
		return "42:100:/usr/sbin/crond:-n", nil
	})
	if err == nil || !strings.Contains(err.Error(), "lacks live descriptor and lock evidence") {
		t.Fatal("process text without held descriptor and kernel lock was accepted", err)
	}
}
