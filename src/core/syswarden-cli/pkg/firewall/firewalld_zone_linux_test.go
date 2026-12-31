//go:build linux

package firewall

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestFirewalldProtectedInterfaceZoneSelection_SW_FW_001(t *testing.T) {
	for _, test := range []struct {
		name, zones string
		interfaces  []string
		want, fail  string
	}{
		{name: "unscoped multi-zone remains refused", zones: "docker\n  interfaces: docker0\npublic\n  interfaces: eth0", fail: "configure integrations.ha.firewalld_interfaces"},
		{name: "explicit host beside Docker", zones: "docker\n  interfaces: docker0 br-test\npublic (default)\n  interfaces: eth0", interfaces: []string{"eth0"}, want: "public"},
		{name: "custom zone beside Docker", zones: "docker (default)\n  interfaces: docker0\nwork\n  interfaces: eth0", interfaces: []string{"eth0"}, want: "work"},
		{name: "zone names do not imply role", zones: "public\n  interfaces: br-test\ndocker\n  interfaces: eth0", interfaces: []string{"eth0"}, want: "docker"},
		{name: "multiple protected interfaces in same zone", zones: "public\n  interfaces: eth0 eth1\nwork\n  interfaces: eth2", interfaces: []string{"eth0", "eth1"}, want: "public"},
		{name: "protected interfaces span zones", zones: "public\n  interfaces: eth0\nwork\n  interfaces: eth1", interfaces: []string{"eth0", "eth1"}, fail: "span multiple firewalld zones"},
		{name: "missing binding is not a default fallback", zones: "public (default)\n  interfaces: eth1\ndocker\n  interfaces: docker0", interfaces: []string{"eth0"}, fail: "has no active firewalld zone binding"},
		{name: "every protected interface needs a binding", zones: "public\n  interfaces: eth0", interfaces: []string{"eth0", "eth1"}, fail: "has no active firewalld zone binding"},
		{name: "source does not bind interface", zones: "trusted\n  sources: 192.0.2.0/24", interfaces: []string{"eth0"}, fail: "has no active firewalld zone binding"},
		{name: "ambiguous source detail", zones: "work\n  interfaces: eth0\n  sources 192.0.2.0/24", fail: "unrecognized active"},
		{name: "repeated zone", zones: "work\n  interfaces: eth0\nwork\n  sources: ipset:clients", fail: "duplicate active"},
		{name: "duplicate cross-zone interface", zones: "public\n  interfaces: eth0\nwork\n  interfaces: eth0", interfaces: []string{"eth0"}, fail: "duplicate bindings"},
		{name: "duplicate same-zone interface", zones: "public\n  interfaces: eth0 eth0", interfaces: []string{"eth0"}, fail: "duplicate bindings"},
		{name: "invalid selected interface", zones: "public\n  interfaces: eth0", interfaces: []string{"eth0;"}, fail: "invalid API firewalld interface"},
		{name: "malformed unselected binding", zones: "public\n  interfaces: eth0\nwork\n  interfaces: bad;", interfaces: []string{"eth0"}, fail: "invalid active firewalld interface"},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			command := filepath.Join(directory, "firewall-cmd")
			writeRootedExecutableTestFile(t, command, []byte(statefulFirewalldWrapperTestScript))
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", test.zones)
			resolved, err := resolveFirewalldPortZone(command, test.interfaces)
			got := resolved.name
			if test.fail != "" {
				if err == nil || !strings.Contains(err.Error(), test.fail) || got != "" {
					t.Fatalf("zone=%q error=%v, want refusal containing %q", got, err, test.fail)
				}
			} else if err != nil || got != test.want {
				t.Fatalf("zone=%q error=%v, want %q", got, err, test.want)
			}
		})
	}
}

func TestFirewalldSelectedZoneSourceUniqueness(t *testing.T) {
	command := filepath.Join(t.TempDir(), "firewall-cmd")
	writeRootedExecutableTestFile(t, command, []byte(statefulFirewalldWrapperTestScript))
	const selected = "public\n  interfaces: sw0\n  sources: ipset:clients 2001:db8::/64"
	const bridge = "\ncontainer\n  interfaces: br-test\n  sources: ipset:other ipset:other"
	for _, tc := range []struct {
		name, zones string
		explicit    bool
		valid       bool
	}{
		{"implicit duplicate", selected + " ipset:clients", false, false},
		{"explicit duplicate", selected + "\n  sources: 2001:db8::/64" + bridge, true, false},
		{"distinct sources", selected, false, true},
		{"independent bridge", selected + bridge, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			commands := filepath.Join(t.TempDir(), "commands")
			t.Setenv("SYSWARDEN_WRAPPER_LOG", commands)
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", tc.zones)
			var interfaces []string
			if tc.explicit {
				interfaces = []string{"sw0"}
			}
			got, err := resolveFirewalldPortZone(command, interfaces)
			if string(readRootedTestFile(t, commands)) != "firewall-cmd --get-active-zones\n" {
				t.Fatal("zone resolution went beyond reading the active bindings")
			}
			if tc.valid {
				if err != nil || got.name != "public" || strings.Join(got.sources, " ") != "2001:db8::/64 ipset:clients" {
					t.Fatal("distinct selected sources rejected", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "duplicate source binding") ||
				got.name != "" || got.interfaces != nil || got.sources != nil {
				t.Fatal("ambiguous source list produced a binding", err)
			}
		})
	}
}

func TestFirewalldSelectedZoneSourceCollision(t *testing.T) {
	for _, selection := range []struct {
		name, other string
		api         []string
	}{
		{"implicit", "other\n  sources: ", nil},
		{"explicit", "other\n  interfaces: br-test\n  sources: ", []string{"sw0"}},
	} {
		for _, token := range []string{"ipset:clients", "2001:db8::/64", "192.0.2.0/24"} {
			t.Run(selection.name+"/"+token, func(t *testing.T) {
				f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
				base := "work\n  interfaces: sw0\n  sources: " + token + "\n" + selection.other
				t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "probes"))
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", base+"ipset:other")
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", base+"ipset:other "+token)
				plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{pendingTestPort}, selection.api)
				if err != nil {
					t.Fatal("independent source prevented preflight", err)
				}
				if err := reconcileLinuxFirewallWrapperPlan(plan); err == nil ||
					!strings.Contains(err.Error(), "source binding spans") || strings.Contains(err.Error(), token) {
					t.Fatal("ambiguous source ownership passed or exposed a source token", err)
				}
				f.assertNoMutation(t)
				if got := string(readRootedTestFile(t, f.receipt)); got != linuxWrapperStateVersion+"\n"+pendingTestReceipt {
					t.Fatal("source conflict changed pending ownership")
				}
			})
		}
	}
}

func TestFirewalldUnrelatedZoneAppearingDuringTransaction_SW_FW_001(t *testing.T) {
	// Probes eight and nine surround the last membership checks after
	// both port writes. Earlier probes cover the same race at precommit
	// and before mutation.
	for _, probe := range []int{2, 3, 4, 5, 6, 7, 8, 9} {
		t.Run(strconv.Itoa(probe), func(t *testing.T) {
			directory := t.TempDir()
			ownership := filepath.Join(directory, "ownership.state")
			useLinuxWrapperStateFile(t, ownership)
			logPath := filepath.Join(directory, "commands.log")
			writeRootedExecutableTestFile(t, filepath.Join(directory, "firewall-cmd"), []byte(statefulFirewalldWrapperTestScript))
			t.Setenv("PATH", directory)
			t.Setenv("SYSWARDEN_WRAPPER_STATE", filepath.Join(directory, "rules"))
			t.Setenv("SYSWARDEN_WRAPPER_LOG", logPath)
			t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(directory, "probes"))
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_SWITCH_AT", strconv.Itoa(probe))
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", "public (default)\n  interfaces: eth0 eth1\n  sources: ipset:clients 2001:db8::/64")
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", "docker\n  interfaces: docker0 br-test\npublic (default)\n  interfaces: eth1 eth0\n  sources: 2001:db8::/64 ipset:clients\ntrusted\n  sources: 192.0.2.0/24")
			verification := minimalVerificationPlan(0)
			runner := newFakeNFTRunner(verification)
			var plan *linuxWrapperReconciliationPlan
			id, err := applyNftablesPolicyWithWrappers(context.Background(), runner, directory, minimalNftRules(), nil, verification,
				func() error {
					var prepareErr error
					plan, prepareErr = prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{"62028"}, []string{"eth0"})
					return prepareErr
				},
				func() error { return reattestLinuxWrapperPlan(plan) },
				func() error { return reconcileLinuxFirewallWrapperPlan(plan) },
			)
			if err != nil || id == "" || runner.mainApplyCalls != 1 || runner.rollbackApplyCalls != 0 {
				t.Fatalf("unrelated zone invalidated the transaction: id=%q apply=%d rollback=%d err=%v", id, runner.mainApplyCalls, runner.rollbackApplyCalls, err)
			}
			if got := string(readRootedTestFile(t, ownership)); got != linuxWrapperStateVersion+"\nfirewalld\tport\t62028\tpublic\towned\n" {
				t.Fatalf("final ownership was not verified: %q", got)
			}
			if got := strings.TrimSpace(string(readRootedTestFile(t, filepath.Join(directory, "probes")))); got != "9" {
				t.Fatalf("final reinspection was not exercised: %q", got)
			}
			commands := string(readRootedTestFile(t, logPath))
			for _, forbidden := range []string{"--zone=docker", "--reload", "--change-interface", "--remove-interface", "--set-default-zone"} {
				if strings.Contains(commands, forbidden) {
					t.Fatalf("unexpected shared policy mutation %q:\n%s", forbidden, commands)
				}
			}
		})
	}
}

func TestFirewalldProtectedInterfaceScopeSurvivesReload_SW_FW_001(t *testing.T) {
	directory := t.TempDir()
	statePath := filepath.Join(directory, "ownership.state")
	useLinuxWrapperStateFile(t, statePath)
	rulesPath := filepath.Join(directory, "rules")
	logPath := filepath.Join(directory, "commands.log")
	writeRootedExecutableTestFile(t, filepath.Join(directory, "firewall-cmd"), []byte(statefulFirewalldWrapperTestScript))
	t.Setenv("PATH", directory)
	t.Setenv("SYSWARDEN_WRAPPER_STATE", rulesPath)
	t.Setenv("SYSWARDEN_WRAPPER_LOG", logPath)
	t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", "docker\n  interfaces: docker0\npublic\n  interfaces: eth0")
	// Unrelated container policy is present in both firewalld scopes.
	for _, path := range []string{rulesPath, rulesPath + ".runtime"} {
		if err := os.WriteFile(path, []byte("docker|port=8443/tcp\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	interfaces := []string{"eth0"}
	plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{"62028"}, interfaces)
	if err != nil {
		t.Fatal(err)
	}
	interfaces[0] = "docker0"
	if err := reattestLinuxWrapperPlan(plan); err != nil {
		t.Fatalf("caller slice changed the pinned scope: %v", err)
	}
	if err := reconcileLinuxFirewallWrapperPlan(plan); err != nil {
		t.Fatal(err)
	}
	// A service restart may recreate runtime policy from permanent state.
	if err := os.WriteFile(rulesPath+".runtime", readRootedTestFile(t, rulesPath), 0600); err != nil {
		t.Fatal(err)
	}
	plan, err = prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{"62028"}, []string{"eth0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := reconcileLinuxFirewallWrapperPlan(plan); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{rulesPath, rulesPath + ".runtime"} {
		got := string(readRootedTestFile(t, path))
		if got != "docker|port=8443/tcp\npublic|port=62028/tcp\n" {
			t.Fatalf("unexpected scoped policy in %s: %q", path, got)
		}
	}
	if got := string(readRootedTestFile(t, statePath)); got != linuxWrapperStateVersion+"\nfirewalld\tport\t62028\tpublic\towned\n" {
		t.Fatalf("ownership escaped the explicit zone: %q", got)
	}
	// Exact removal must not depend on resolving a currently unique port zone.
	if err := applyLinuxFirewallWrappers(nil, nil); err != nil {
		t.Fatalf("remove scoped owned permission: %v", err)
	}
	for _, path := range []string{rulesPath, rulesPath + ".runtime"} {
		if got := string(readRootedTestFile(t, path)); got != "docker|port=8443/tcp\n" {
			t.Fatalf("removal changed unrelated Docker policy in %s: %q", path, got)
		}
	}
	commands := string(readRootedTestFile(t, logPath))
	for _, forbidden := range []string{"--zone=docker", "--reload", "--change-interface", "--remove-interface", "--set-default-zone"} {
		if strings.Contains(commands, forbidden) {
			t.Fatalf("unexpected shared policy mutation %q:\n%s", forbidden, commands)
		}
	}
}

func TestFirewalldProtectedInterfaceRebindingRefusedBeforeNftCommit_SW_FW_001(t *testing.T) {
	directory := t.TempDir()
	useLinuxWrapperStateFile(t, filepath.Join(directory, "ownership.state"))
	writeRootedExecutableTestFile(t, filepath.Join(directory, "firewall-cmd"), []byte(statefulFirewalldWrapperTestScript))
	t.Setenv("PATH", directory)
	t.Setenv("SYSWARDEN_WRAPPER_STATE", filepath.Join(directory, "rules"))
	t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(directory, "probes"))
	t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", "public\n  interfaces: eth0\ndocker\n  interfaces: docker0")
	t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", "work\n  interfaces: eth0\ndocker\n  interfaces: docker0")
	verification := minimalVerificationPlan(0)
	runner := newFakeNFTRunner(verification)
	var plan *linuxWrapperReconciliationPlan
	_, err := applyNftablesPolicyWithWrappers(context.Background(), runner, directory, minimalNftRules(), nil, verification,
		func() error {
			var prepareErr error
			plan, prepareErr = prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{"62028"}, []string{"eth0"})
			return prepareErr
		},
		func() error { return reattestLinuxWrapperPlan(plan) },
		func() error { return reconcileLinuxFirewallWrapperPlan(plan) },
	)
	if err == nil || !strings.Contains(err.Error(), `active firewalld port zone changed from "public" to "work"`) {
		t.Fatalf("changed binding was not refused: %v", err)
	}
	if runner.mainApplyCalls != 0 || runner.rollbackApplyCalls != 0 {
		t.Fatalf("changed binding mutated nftables: %d/%d", runner.mainApplyCalls, runner.rollbackApplyCalls)
	}
}

func TestFirewalldZoneInterfaceDrift_SW_FW_001(t *testing.T) {
	const initial = "work\n  interfaces: br-api0 eth1\npublic\n  interfaces: docker0 br-test"
	const initialWithSources = "work\n  interfaces: br-api0 eth1\n  sources: ipset:api"
	const expanded = "work\n  interfaces: br-api0 eth1 br-test\npublic\n  interfaces: docker0"
	const otherRules = "trusted|port=8443/tcp\npublic|port=64123/tcp\n"
	for _, test := range []struct {
		name                    string
		probe                   int
		after                   string
		unscoped                bool
		sourceChange            bool
		wantApply, wantRollback int
	}{
		{name: "source added before commit", probe: 2, sourceChange: true, after: initialWithSources + " ipset:extra"},
		{name: "source removed before persistence", probe: 3, sourceChange: true, after: initial, wantApply: 1, wantRollback: 1},
		{name: "source replaced during final verification", probe: 8, sourceChange: true, after: strings.Replace(initialWithSources, "ipset:api", "ipset:other", 1), wantApply: 1},
		{name: "bridge joins before commit", probe: 2, after: expanded},
		{name: "peer leaves before persistence", probe: 3, after: "work\n  interfaces: br-api0\npublic\n  interfaces: docker0 br-test", wantApply: 1, wantRollback: 1},
		{name: "peer replaced before reconciliation", probe: 4, after: "work\n  interfaces: br-api0 br-test\npublic\n  interfaces: docker0", wantApply: 1},
		{name: "unique zone changes interfaces before mutation", probe: 5, unscoped: true, after: "work\n  interfaces: docker0", wantApply: 1},
		{name: "bridge joins during final verification", probe: 8, after: expanded, wantApply: 1},
		{name: "bridge joins during final permission read", probe: 9, after: expanded, wantApply: 1},
		{name: "source joins during final permission read", probe: 9, sourceChange: true, after: initialWithSources + " ipset:extra", wantApply: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
			for _, path := range []string{f.rules, f.rules + ".runtime"} {
				f.write(t, path, otherRules)
			}
			before := initial
			kind := "interface"
			if test.sourceChange {
				before, kind = initialWithSources, "source"
			}
			selected := []string{"br-api0"}
			if test.unscoped {
				before = "work\n  interfaces: br-api0"
				selected = nil
			}
			t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "probes"))
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_SWITCH_AT", strconv.Itoa(test.probe))
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", before)
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", test.after)

			verification := minimalVerificationPlan(0)
			runner := newFakeNFTRunner(verification)
			var plan *linuxWrapperReconciliationPlan
			_, err := applyNftablesPolicyWithWrappers(context.Background(), runner, f.directory, minimalNftRules(), nil, verification,
				func() error {
					var prepareErr error
					plan, prepareErr = prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{pendingTestPort}, selected)
					return prepareErr
				},
				func() error { return reattestLinuxWrapperPlan(plan) },
				func() error { return reconcileLinuxFirewallWrapperPlan(plan) },
			)
			if err == nil || !strings.Contains(err.Error(), kind+` bindings in firewalld port zone "work" changed after preflight`) {
				t.Fatalf("same-zone membership change was not refused: %v", err)
			}
			if runner.mainApplyCalls != test.wantApply || runner.rollbackApplyCalls != test.wantRollback {
				t.Fatalf("nftables apply/rollback = %d/%d, want %d/%d", runner.mainApplyCalls, runner.rollbackApplyCalls, test.wantApply, test.wantRollback)
			}
			if test.probe >= 4 && !strings.Contains(err.Error(), "committed and remains authoritative") {
				t.Fatalf("lost committed nftables outcome: %v", err)
			}
			if got := string(readRootedTestFile(t, f.receipt)); got != linuxWrapperStateVersion+"\n"+pendingTestReceipt {
				t.Fatalf("scope change lost or promoted pending ownership: %q", got)
			}
			want := otherRules
			if test.probe >= 8 {
				// Final verification runs after both port writes. Preserve the
				// permission and pending receipt for verified attribution.
				want += "work|port=64123/tcp\n"
			} else {
				f.assertNoMutation(t)
			}
			for _, path := range []string{f.rules, f.rules + ".runtime"} {
				if got := string(readRootedTestFile(t, path)); got != want {
					t.Fatalf("unexpected policy in %s: %q", path, got)
				}
			}
		})
	}
}

func TestFirewalldTrustedZoneTracksVerifiedSourceChanges(t *testing.T) {
	dir := t.TempDir()
	ownership := filepath.Join(dir, "ownership.state")
	useLinuxWrapperStateFile(t, ownership)
	// Derive the observed binding from runtime policy so the same test
	// covers either ordering of the port and source operations.
	const hook = `if [ "$1" = "--get-active-zones" ]; then
        printf 'trusted\n  interfaces: eth0\n  sources: ipset:admin'
        if [ -f "$runtime" ]; then
            while IFS= read -r line; do
                [ "$line" = 'trusted|source=192.0.2.0/24' ] && printf ' 192.0.2.0/24'
            done < "$runtime"
        fi
        printf '\n'
        exit 0
    fi`
	script := strings.Replace(statefulFirewalldWrapperTestScript, `if [ "$1" = "--get-active-zones" ]; then`, hook+"\n"+`if [ "$1" = "--get-active-zones" ]; then`, 1)
	writeRootedExecutableTestFile(t, filepath.Join(dir, "firewall-cmd"), []byte(script))
	t.Setenv("PATH", dir)
	t.Setenv("SYSWARDEN_WRAPPER_STATE", filepath.Join(dir, "rules"))
	t.Setenv("SYSWARDEN_WRAPPER_LOG", filepath.Join(dir, "commands.log"))
	const prefix = "192.0.2.0/24"
	for _, test := range []struct {
		name    string
		trusted []string
	}{
		{"add", []string{prefix}},
		{"remove", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			verification := minimalVerificationPlan(0)
			runner := newFakeNFTRunner(verification)
			var plan *linuxWrapperReconciliationPlan
			_, err := applyNftablesPolicyWithWrappers(t.Context(), runner, dir, minimalNftRules(), nil, verification,
				func() error {
					var prepareErr error
					plan, prepareErr = prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", test.trusted, []string{"62028"}, []string{"eth0"})
					return prepareErr
				}, func() error { return reattestLinuxWrapperPlan(plan) }, func() error { return reconcileLinuxFirewallWrapperPlan(plan) })
			if err != nil {
				t.Fatal("verified source change refused", err)
			}
			data := string(readRootedTestFile(t, ownership))
			if strings.Contains(data, "ipset:admin") || strings.Contains(data, "pending") || strings.Contains(data, prefix) != (test.trusted != nil) {
				t.Fatalf("unexpected ownership %q", data)
			}
		})
	}
}

func TestFirewalldSelectedZoneSourceAliases(t *testing.T) {
	if firewalldSourceKey("::ffff:192.0.2.1") == firewalldSourceKey("192.0.2.1") {
		t.Fatal("mapped IPv6 source lost its address family")
	}
	for _, tc := range []struct{ kind, original, alias string }{
		{"ipv4 host", "192.0.2.1", "192.0.2.1/32"},
		{"ipv6 host", "2001:db8::1/128", "2001:0DB8::1"},
		{"ipv6 network", "2001:db8::/64", "2001:0db8:0:0::/64"},
		{"mapped ipv6 host", "::ffff:192.0.2.1", "::FFFF:c000:201/128"},
		{"mapped ipv6 network", "::ffff:192.0.2.0/120", "::FFFF:c000:200/120"},
		{"mac", "02:00:00:00:00:aa", "02:00:00:00:00:AA"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
			base := "work\n  interfaces: sw0\n  sources: " + tc.original
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", base+" "+tc.alias)
			if got, err := resolveFirewalldPortZone(f.command, nil); got.name != "" || err == nil ||
				!strings.Contains(err.Error(), "duplicate source binding") {
				t.Fatal("implicit selection accepted equivalent source tokens", err)
			}
			const other = "\ncontainer\n  interfaces: br-test\n  sources: ipset:admin ipset:admin"
			t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "probes"))
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", base+other)
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", base+other+" "+tc.alias)
			plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{pendingTestPort}, []string{"sw0"})
			if err != nil {
				t.Fatal("unrelated bindings prevented preflight", err)
			}
			if err := reconcileLinuxFirewallWrapperPlan(plan); err == nil || !strings.Contains(err.Error(), "source binding spans") ||
				strings.Contains(err.Error(), tc.original) || strings.Contains(err.Error(), tc.alias) {
				t.Fatal("equivalent cross-zone source accepted or disclosed", err)
			}
			f.assertNoMutation(t)
			if got := string(readRootedTestFile(t, f.receipt)); got != linuxWrapperStateVersion+"\n"+pendingTestReceipt {
				t.Fatal("source ambiguity changed the pending receipt")
			}
			for _, path := range []string{f.rules, f.rules + ".runtime"} {
				if got := string(readRootedTestFile(t, path)); got != "trusted|port=8443/tcp\n" {
					t.Fatal("source ambiguity changed an unrelated permission")
				}
			}
		})
	}
}

func TestFirewalldReplayRechecksZoneAfterMembership(t *testing.T) {
	const policy = "public|port=64123/tcp\nwork|port=64123/tcp\n"
	const zones = "work\n  interfaces: sw0\npublic\n  interfaces: br0"
	for _, owner := range []string{"owned", "external"} {
		for _, change := range []string{"bridge", "source"} {
			t.Run(owner+"/"+change, func(t *testing.T) {
				f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
				receipt := linuxWrapperStateVersion + "\n"
				if owner == "owned" {
					receipt += "firewalld\tport\t64123\twork\towned\n"
				}
				f.write(t, f.receipt, receipt)
				f.write(t, f.rules, policy)
				f.write(t, f.rules+".runtime", policy)
				after := "work\n  interfaces: sw0 br0"
				if change == "source" {
					after = strings.Replace(zones, "sw0", "sw0\n  sources: ipset:extra", 1)
				}
				// No writes on replay. The fourth and fifth observations
				// surround the final permanent and runtime membership reads.
				t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "probes"))
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_SWITCH_AT", "5")
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", zones)
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", after)
				plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{pendingTestPort}, []string{"sw0"})
				if err != nil {
					t.Fatal(err)
				}
				err = reconcileLinuxFirewallWrapperPlan(plan)
				if err == nil || !strings.Contains(err.Error(), "bindings in firewalld port zone") || strings.Contains(err.Error(), "ipset:extra") {
					t.Fatal("late zone change ignored or exposed")
				}
				f.assertNoMutation(t)
				for path, want := range map[string]string{f.rules: policy, f.rules + ".runtime": policy, f.receipt: receipt} {
					if got := string(readRootedTestFile(t, path)); got != want {
						t.Fatal("replay changed policy or ownership")
					}
				}
			})
		}
	}
}

func TestFirewalldRejectsConflictingDefaultZones(t *testing.T) {
	const stable = "work (default)\n  interfaces: sw0\npublic\n  interfaces: bridge0"
	const changed = "work (default)\n  interfaces: sw0\npublic (default)\n  interfaces: bridge0"
	f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
	t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", stable)
	t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "zone-probes"))
	t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", changed)
	t.Setenv("SYSWARDEN_ACTIVE_ZONES_SWITCH_AT", "2")
	initial := string(readRootedTestFile(t, f.receipt))
	plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{pendingTestPort}, []string{"sw0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := reconcileLinuxFirewallWrapperPlan(plan); err == nil || !strings.Contains(err.Error(), "multiple default annotations") {
		t.Fatal("inconsistent zone inventory accepted", err)
	}
	f.assertNoMutation(t)
	if got := string(readRootedTestFile(t, f.receipt)); got != initial {
		t.Fatal("ownership changed on ambiguous replay")
	}
}

func TestFirewalldRechecksSelectedDefaultAnnotation(t *testing.T) {
	const selected = "work (default)\n  interfaces: sw0\npublic\n  interfaces: bridge0"
	const other = "work\n  interfaces: sw0\npublic (default)\n  interfaces: bridge0"
	const unmarked = "work\n  interfaces: sw0\npublic\n  interfaces: bridge0"
	const preserved = "public|port=64123/tcp\ntrusted|port=8443/tcp\n"
	const added = "work|port=64123/tcp\n"
	for _, tc := range []struct{ name, before, after string }{
		{"gained", other, selected}, {"lost", selected, other},
		{"appeared", unmarked, selected}, {"disappeared", selected, unmarked},
	} {
		for _, probe := range []string{"2", "5"} {
			t.Run(tc.name+"/"+probe, func(t *testing.T) {
				f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
				f.write(t, f.rules, preserved)
				f.write(t, f.rules+".runtime", preserved)
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", tc.before)
				t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "zone-probes"))
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", tc.after)
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_SWITCH_AT", probe)
				plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{pendingTestPort}, []string{"sw0"})
				if err != nil {
					t.Fatal(err)
				}
				if err := reconcileLinuxFirewallWrapperPlan(plan); err == nil || !strings.Contains(err.Error(), "default annotation") {
					t.Fatal("changed default role accepted", err)
				}
				// The fifth observation follows the permanent write.
				permanent := preserved
				if probe == "5" {
					permanent += added
				} else {
					f.assertNoMutation(t)
				}
				for name, want := range map[string]string{
					f.receipt: linuxWrapperStateVersion + "\n" + pendingTestReceipt,
					f.rules:   permanent, f.rules + ".runtime": preserved,
				} {
					if got := string(readRootedTestFile(t, name)); got != want {
						t.Fatal("unexpected permission or receipt change")
					}
				}
			})
		}
	}
}

func TestFirewalldRechecksOverlappingPeerSources(t *testing.T) {
	const selected = "work\n  interfaces: sw0\n  sources: 192.0.2.0/25 192.0.2.0/28 2001:db8:1::/64\n"
	const bridge = "public\n  interfaces: bridge0\n  sources: "
	const preserved = "public|port=64123/tcp\ntrusted|port=8443/tcp\n"
	for _, tc := range []struct{ name, before, after string }{
		{"narrower", "192.0.2.192/26", "192.0.2.64/26"},
		{"wider", "192.0.2.0/24", "192.0.2.192/26"},
		{"host", "ipset:other", "ipset:other 2001:db8:1::1"},
		{"moved", "2001:db8::/32", "ipset:other\nother\n  sources: 2001:db8::/32"},
	} {
		for _, probe := range []string{"2", "5"} {
			t.Run(tc.name+"/"+probe, func(t *testing.T) {
				f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
				f.write(t, f.rules, preserved)
				f.write(t, f.rules+".runtime", preserved)
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", selected+bridge+tc.before)
				t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "zone-probes"))
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", selected+bridge+tc.after)
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_SWITCH_AT", probe)
				plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{pendingTestPort}, []string{"sw0"})
				if err != nil {
					t.Fatal("stable overlap prevented preflight", err)
				}
				err = reconcileLinuxFirewallWrapperPlan(plan)
				if err == nil || !strings.Contains(err.Error(), "overlapping source") ||
					strings.Contains(err.Error(), "192.0.") || strings.Contains(err.Error(), "2001:") {
					t.Fatal("changed overlap ignored or source exposed")
				}
				permanent := preserved
				if probe == "5" {
					permanent += "work|port=64123/tcp\n"
				} else {
					f.assertNoMutation(t)
				}
				for name, want := range map[string]string{
					f.receipt: linuxWrapperStateVersion + "\n" + pendingTestReceipt,
					f.rules:   permanent, f.rules + ".runtime": preserved,
				} {
					if got := string(readRootedTestFile(t, name)); got != want {
						t.Fatal("changed overlap altered permissions or pending ownership")
					}
				}
			})
		}
	}
	f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
	t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", selected+bridge+"192.0.2.1 2001:db8:2::/64")
	t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "zone-probes"))
	t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", selected+bridge+"2001:db8:3::/64 192.0.2.1")
	plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{pendingTestPort}, []string{"sw0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := reconcileLinuxFirewallWrapperPlan(plan); err != nil {
		t.Fatal("unrelated change interrupted stable overlapping scopes", err)
	}
}

func TestFirewalldOverlapTracksVerifiedPeerSourceChanges(t *testing.T) {
	binding := firewalldZoneBinding{name: "work", sources: []string{"192.0.2.0/24"}, otherSources: make(map[firewalldPeerSource]int)}
	rule := linuxWrapperRule{backend: "firewalld", kind: "source", zone: "trusted", value: "192.0.2.1"}
	peer := firewalldPeerSource{rule.zone, rule.value}
	observed := firewalldZoneBinding{otherSources: map[firewalldPeerSource]int{peer: 1}}
	if !binding.changedOverlap(observed, nil) {
		t.Fatal("unverified peer change accepted")
	}
	binding.observeSourceChange(rule, true)
	if binding.changedOverlap(observed, nil) {
		t.Fatal("verified source addition ignored")
	}
	binding.observeSourceChange(rule, false)
	if !binding.changedOverlap(observed, nil) || binding.changedOverlap(firewalldZoneBinding{}, nil) {
		t.Fatal("verified source removal ignored")
	}
}

const trustedSourceZones = "work\n  interfaces: sw0\npublic\n  interfaces: bridge0"

func trustedSourceFixtures() []struct{ family, request, alias string } {
	return []struct{ family, request, alias string }{
		{"ipv4", "192.0.2.1", "192.0.2.1/32"},
		{"ipv6", "2001:db8:1::/64", "2001:0db8:1:0::/64"},
	}
}

func TestFirewalldPreservesExistingSourceAssignments(t *testing.T) {
	const zones = trustedSourceZones
	const unrelated = "public|port=64123/tcp\ntrusted|port=8443/tcp\n"
	for _, source := range trustedSourceFixtures() {
		for _, stage := range []string{"api", "bridge", "changed bridge", "other", "trusted"} {
			t.Run(source.family+"/"+stage, func(t *testing.T) {
				f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
				before := zones + "\n  sources: " + source.alias
				switch stage {
				case "api":
					before = strings.Replace(zones, "sw0", "sw0\n  sources: "+source.alias, 1)
				case "changed bridge":
					t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "probes"))
					t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", before)
					before = zones
				case "other", "trusted":
					before = zones + "\n" + stage + "\n  sources: " + source.alias
				}
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", before)
				f.write(t, f.rules, unrelated)
				f.write(t, f.rules+".runtime", unrelated)
				plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", []string{source.request}, []string{pendingTestPort}, []string{"sw0"})
				if stage == "trusted" || stage == "changed bridge" {
					if err != nil {
						t.Fatal("compatible source prevented preflight", err)
					}
					err = reattestLinuxWrapperPlan(plan)
				}
				if stage == "trusted" {
					if err != nil {
						t.Fatal("source in the expected zone prevented reinspection", err)
					}
				} else if err == nil || !strings.Contains(err.Error(), "trusted source") ||
					strings.Contains(err.Error(), source.request) || strings.Contains(err.Error(), source.alias) {
					t.Fatal("conflicting assignment accepted or exposed")
				}
				f.assertNoMutation(t)
				for name, want := range map[string]string{
					f.receipt: linuxWrapperStateVersion + "\n" + pendingTestReceipt, f.rules: unrelated, f.rules + ".runtime": unrelated,
				} {
					if got := string(readRootedTestFile(t, name)); got != want {
						t.Fatal("source review changed unrelated policy or pending ownership")
					}
				}
			})
		}
	}
}

func TestFirewalldRechecksRequestedSourceOverlaps(t *testing.T) {
	const zones = trustedSourceZones
	for _, source := range trustedSourceFixtures() {
		network := firewalldSourcePrefix(source.request)
		outer, err := network.Addr().Prefix(network.Bits() - 1)
		if err != nil {
			t.Fatal(err)
		}
		overlap := zones + "\n  sources: " + outer.String()
		for _, change := range []struct{ name, before, after string }{
			{"added", zones, overlap},
			{"removed", overlap, zones},
			{"moved", overlap, zones + "\nother\n  sources: " + outer.String()},
			{"stable", overlap, overlap},
		} {
			t.Run(source.family+"/"+change.name, func(t *testing.T) {
				f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", change.before)
				t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "probes"))
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", change.after)
				plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", []string{source.request}, []string{pendingTestPort}, []string{"sw0"})
				if err != nil {
					t.Fatal("existing overlap stopped preflight", err)
				}
				err = reattestLinuxWrapperPlan(plan)
				if change.name == "stable" {
					if err != nil {
						t.Fatal("stable overlap stopped reinspection", err)
					}
				} else if err == nil || !strings.Contains(err.Error(), "overlapping source") ||
					strings.Contains(err.Error(), outer.String()) || strings.Contains(err.Error(), source.request) {
					t.Fatal("changed overlap ignored or disclosed")
				}
				f.assertNoMutation(t)
				if string(readRootedTestFile(t, f.receipt)) != linuxWrapperStateVersion+"\n"+pendingTestReceipt {
					t.Fatal("review changed pending ownership")
				}
			})
		}
	}
}
