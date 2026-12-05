//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestActivationCronReadinessAllowsNestedProductOpenRCStart(t *testing.T) {
	host, core, cronie := activationOpenRCFixture(t)
	nativeOpenRCLink(t, host, "run/openrc/starting/syswarden-firewall", "/etc/init.d/syswarden-firewall")
	nativeOpenRCWrite(t, host, "run/openrc/rc.starting", "", 0600)
	t.Setenv("RC_SERVICE", "/etc/init.d/syswarden-firewall")
	t.Setenv("RC_SVCNAME", "syswarden-firewall")
	t.Setenv("PATH", t.TempDir())
	if _, err := observeActivationOpenRCWith(t.Context(), "keep", host, core, cronie); err == nil {
		t.Fatal("full host observer did not demonstrate the nested loader boundary")
	}
	state, proofs, err := captureActivationCronieProvider(t.Context(), "keep", host, cronie)
	if err != nil || state.Scheduler.Unit != "cronie" {
		t.Fatal("cron-only readiness refused a valid provider during product start", err)
	}
	assertActivationCronOnlyProductProofs(t, host, state, proofs)
	observed, err := observeActivationCronieProvider(t.Context(), "keep", host, cronie)
	if err != nil || observed.ProofSHA256 == "" {
		t.Fatal("provider did not retain stable independent evidence", err)
	}
}

func assertActivationCronOnlyProductProofs(t *testing.T, host nativeOpenRCObserver, state activationOpenRCState, proofs map[string]nativeOpenRCProof) {
	t.Helper()
	for _, service := range state.Services {
		if strings.HasPrefix(service.Name, "syswarden") {
			t.Fatal("cron-only readiness classified product service state", service)
		}
	}
	for name, proof := range proofs {
		if name == "run/openrc/rc.starting" || name == "core-process" || strings.HasPrefix(name, "var/lib/syswarden/") {
			t.Fatalf("cron-only readiness captured product lifecycle state: %s", name)
		}
		if !strings.Contains(name, "syswarden") {
			continue
		}
		// Namespace links must remain bound to prove that they do not alias
		// crond. Their protected endpoints are metadata, never service script
		// contents, semantic starting state or loaded-policy observations.
		if proof.identity == nil {
			t.Fatalf("product absence state was captured: %s", name)
		}
		if proof.identity.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(filepath.Join(host.root, name))
			if err != nil || proof.content == "" || proof.content != target {
				t.Fatalf("protected alias proof lost its exact target: %s", name)
			}
		} else if !proof.identity.Mode().IsRegular() || proof.content != "" {
			t.Fatalf("cron-only readiness captured semantic product contents: %s", name)
		}
	}
}

func TestActivationCronReadinessRejectsChangedProvider(t *testing.T) {
	for _, kind := range []string{"daemon", "script", "package", "version", "runlevel", "provider", "options", "bookkeeping", "pid", "between-captures", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			host, _, cronie := activationOpenRCFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch kind {
			case "daemon":
				nativeOpenRCWrite(t, host, "usr/sbin/crond", "changed daemon", 0755)
			case "script":
				nativeOpenRCWrite(t, host, "etc/init.d/cronie", "#!/bin/sh\nprintf changed > sentinel\n", 0755)
			case "package":
				raw := activationOpenRCReadFixture(t, host, "lib/apk/db/installed")
				nativeOpenRCWrite(t, host, "lib/apk/db/installed", strings.Replace(string(raw), "P:cronie\n", "P:foreign\n", 1), 0644)
			case "version":
				raw := activationOpenRCReadFixture(t, host, "lib/apk/db/installed")
				nativeOpenRCWrite(t, host, "lib/apk/db/installed", strings.Replace(string(raw), "V:1.0-r0", "V:2.0-r0", 1), 0644)
			case "runlevel":
				nativeOpenRCLink(t, host, "etc/runlevels/custom/cronie", "/etc/init.d/cronie")
			case "provider":
				nativeOpenRCWrite(t, host, "etc/init.d/dcron", "#!/bin/sh\nexit 0\n", 0755)
			case "options":
				nativeOpenRCWrite(t, host, "etc/conf.d/cronie", "CRON_OPTS=\"-c /foreign\"\n", 0644)
			case "bookkeeping":
				nativeOpenRCWrite(t, host, "run/openrc/daemons/cronie/001", "exec=/usr/sbin/foreign\n", 0644)
			case "pid":
				cronie = func(*nativeOpenRCRead) (string, error) { return "", errors.New("dead provider") }
			case "between-captures":
				calls := 0
				cronie = func(*nativeOpenRCRead) (string, error) {
					calls++
					if calls == 1 {
						return "42:100:/usr/sbin/crond:-n", nil
					}
					return "42:200:/usr/sbin/crond:-n", nil
				}
			case "cancelled":
				cancel()
			}
			if _, err := observeActivationCronieProvider(ctx, "keep", host, cronie); err == nil {
				t.Fatal("unsafe or changed provider admitted")
			}
			if _, err := os.Lstat(filepath.Join(host.root, "sentinel")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("provider script was executed", err)
			}
		})
	}
}
