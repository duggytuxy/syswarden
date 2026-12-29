package firewall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const pendingTestPort = "64123"
const pendingTestReceipt = "firewalld\tport\t64123\twork\tpending\n"

type pendingFirewalldFixture struct {
	directory, receipt, rules, log, command string
}

func newPendingFirewalldFixture(t *testing.T, script string) pendingFirewalldFixture {
	t.Helper()
	d := t.TempDir()
	f := pendingFirewalldFixture{d, filepath.Join(d, "ownership.state"), filepath.Join(d, "rules"), filepath.Join(d, "commands.log"), filepath.Join(d, "firewall-cmd")}
	useLinuxWrapperStateFile(t, f.receipt)
	writeRootedExecutableTestFile(t, f.command, []byte(script))
	t.Setenv("PATH", d)
	t.Setenv("SYSWARDEN_WRAPPER_STATE", f.rules)
	t.Setenv("SYSWARDEN_WRAPPER_LOG", f.log)
	f.write(t, f.receipt, linuxWrapperStateVersion+"\n"+pendingTestReceipt)
	for _, path := range []string{f.rules, f.rules + ".runtime"} {
		f.write(t, path, "trusted|port=8443/tcp\n")
	}
	return f
}

func (f pendingFirewalldFixture) write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func (f pendingFirewalldFixture) assertNoMutation(t *testing.T) {
	t.Helper()
	calls := string(readRootedTestFile(t, f.log))
	for _, forbidden := range []string{"--add-", "--remove-", "--reload", "--change-interface"} {
		if strings.Contains(calls, forbidden) {
			t.Fatalf("unexpected firewall mutation %q:\n%s", forbidden, calls)
		}
	}
}

func TestStalePendingFirewalldPortRecovery_SW_FW_001(t *testing.T) {
	for _, mode := range []string{"no desired port", "already owned other zone", "new desired other zone"} {
		t.Run(mode, func(t *testing.T) {
			f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
			var ports []string
			want := "trusted|port=8443/tcp\n"
			wantReceipt := linuxWrapperStateVersion + "\n"
			if mode != "no desired port" {
				ports = []string{pendingTestPort}
				want += "public|port=64123/tcp\n"
				wantReceipt += "firewalld\tport\t64123\tpublic\towned\n"
			}
			if mode == "already owned other zone" {
				f.write(t, f.receipt, wantReceipt+pendingTestReceipt)
				f.write(t, f.rules, want)
				f.write(t, f.rules+".runtime", want)
			}
			for range 2 {
				if err := applyLinuxFirewallWrappers(nil, ports); err != nil {
					t.Fatal(err)
				}
				if got := string(readRootedTestFile(t, f.receipt)); got != wantReceipt {
					t.Fatalf("unexpected receipt: %q", got)
				}
				for _, path := range []string{f.rules, f.rules + ".runtime"} {
					if got := string(readRootedTestFile(t, path)); got != want {
						t.Fatalf("unexpected policy: %q", got)
					}
				}
				// Simulate runtime restoration from persistent policy, not a
				// claim of real firewalld reload or native reboot coverage.
				f.write(t, f.rules+".runtime", string(readRootedTestFile(t, f.rules)))
			}
			if mode != "new desired other zone" {
				f.assertNoMutation(t)
			}
			if strings.Contains(string(readRootedTestFile(t, f.log)), "--remove-") {
				t.Fatal("pending recovery deleted a permission")
			}
		})
	}
}

func TestStalePendingFirewalldPortPresentRefusedBeforeCommit_SW_FW_001(t *testing.T) {
	for _, scope := range []string{"runtime", "permanent", "both"} {
		t.Run(scope, func(t *testing.T) {
			f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
			for _, path := range []string{f.rules, f.rules + ".runtime"} {
				if scope == "both" || scope == "runtime" && strings.HasSuffix(path, ".runtime") || scope == "permanent" && path == f.rules {
					f.write(t, path, "trusted|port=8443/tcp\nwork|port=64123/tcp\n")
				}
			}
			verification := minimalVerificationPlan(0)
			runner := newFakeNFTRunner(verification)
			_, err := applyNftablesPolicyWithWrappers(context.Background(), runner, f.directory, minimalNftRules(), nil, verification,
				func() error { _, e := prepareLinuxFirewallWrapperReconciliation(nil, nil); return e }, nil, nil)
			if err == nil || !strings.Contains(err.Error(), "remains present") || runner.mainApplyCalls != 0 || runner.rollbackApplyCalls != 0 {
				t.Fatalf("pending permission was not refused before commit: %v", err)
			}
			if got := string(readRootedTestFile(t, f.receipt)); got != linuxWrapperStateVersion+"\n"+pendingTestReceipt {
				t.Fatalf("refusal changed receipt: %q", got)
			}
			f.assertNoMutation(t)
		})
	}
}

func TestStalePendingFirewalldPortRejectsUnknownObservations_SW_FW_001(t *testing.T) {
	for _, test := range []struct{ name, change string }{
		{"empty negative response", "exit 1"},
		{"permission error", "printf 'not authorized\\n'; exit 1"},
		{"unexpected status", "printf 'no\\n'; exit 2"},
		{"daemon unavailable", "printf 'no\\n'; exit 252"},
		{"contradictory success", "printf 'no\\n'; exit 0"},
		{"mixed output", "printf 'warning\\nno\\n'; exit 1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			script := strings.Replace(statefulFirewalldWrapperTestScript, `selector="$zone|${argument#--query-}"`, `selector="$zone|${argument#--query-}"`+"\n        "+test.change, 1)
			f := newPendingFirewalldFixture(t, script)
			if err := applyLinuxFirewallWrappers(nil, nil); err == nil {
				t.Fatal("unknown observation authorized receipt retirement")
			}
			if got := string(readRootedTestFile(t, f.receipt)); got != linuxWrapperStateVersion+"\n"+pendingTestReceipt {
				t.Fatalf("unknown observation changed receipt: %q", got)
			}
			f.assertNoMutation(t)
		})
	}
}

func TestStalePendingFirewalldPortReappearanceNeverRemoved_SW_FW_001(t *testing.T) {
	// Only the obsolete port is queried in this fixture. Two queries occur at
	// each complete absence gate, including the final pre-receipt-write gate.
	for probe := 3; probe <= 10; probe++ {
		t.Run(strconv.Itoa(probe), func(t *testing.T) {
			f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
			t.Setenv("SYSWARDEN_QUERY_SEQUENCE_FILE", filepath.Join(f.directory, "probes"))
			t.Setenv("SYSWARDEN_OPERATOR_APPEAR_QUERY", strconv.Itoa(probe))
			if err := applyLinuxFirewallWrappers(nil, nil); err == nil {
				t.Fatal("reappearing pending permission was forgotten")
			}
			if got := string(readRootedTestFile(t, f.receipt)); got != linuxWrapperStateVersion+"\n"+pendingTestReceipt {
				t.Fatalf("interleaving lost pending evidence: %q", got)
			}
			for _, path := range []string{f.rules, f.rules + ".runtime"} {
				if !strings.Contains(string(readRootedTestFile(t, path)), "work|port=64123/tcp") {
					t.Fatal("concurrent administrator permission was removed")
				}
			}
			f.assertNoMutation(t)
		})
	}
}

func TestStalePendingFirewalldPortChangedReceiptIsPreserved_SW_FW_001(t *testing.T) {
	f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
	plan, err := prepareLinuxFirewallWrapperReconciliation(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	changed := linuxWrapperStateVersion + "\n" + pendingTestReceipt + "firewalld\tport\t64124\twork\towned\n"
	f.write(t, f.receipt, changed)
	if err := reconcileLinuxFirewallWrapperPlan(plan); err == nil || !strings.Contains(err.Error(), "ownership state changed") {
		t.Fatalf("changed receipt accepted: %v", err)
	}
	if got := string(readRootedTestFile(t, f.receipt)); got != changed {
		t.Fatalf("changed receipt overwritten: %q", got)
	}
	f.assertNoMutation(t)
}

func TestStalePendingFirewalldPortUnknownFrontendPreservesEvidence_SW_FW_001(t *testing.T) {
	for _, test := range []struct{ name, old, replacement string }{
		{"inactive", "printf 'running\\n'\n    exit 0", "printf 'not running\\n'\n    exit 252"},
		{"missing recorded zone", "printf 'public trusted work\\n'", "printf 'public trusted\\n'"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newPendingFirewalldFixture(t, strings.Replace(statefulFirewalldWrapperTestScript, test.old, test.replacement, 1))
			if err := applyLinuxFirewallWrappers(nil, nil); err == nil {
				t.Fatal("unavailable frontend or zone accepted as absence")
			}
			if got := string(readRootedTestFile(t, f.receipt)); got != linuxWrapperStateVersion+"\n"+pendingTestReceipt {
				t.Fatalf("unknown frontend discarded receipt: %q", got)
			}
			f.assertNoMutation(t)
		})
	}
}

func TestFirewalldPendingRetirementRechecksAPIIngress(t *testing.T) {
	const hook = `if [ "$1" = "--zone=work" ] && [ "$2" = "--query-port=64123/tcp" ]; then
    reads=0
    if [ -f "$state.reads" ]; then read -r reads < "$state.reads"; fi
    reads=$((reads + 1))
    printf '%s\n' "$reads" > "$state.reads"
    if [ "$reads" = "$SYSWARDEN_MOVE_AT" ]; then : > "$state.changed"; fi
fi
if [ -f "$state.changed" ]; then SYSWARDEN_ACTIVE_ZONES_OUTPUT="$SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER"; fi
`
	script := strings.Replace(statefulFirewalldWrapperTestScript, `if [ "$1" = "--state" ]`, hook+`if [ "$1" = "--state" ]`, 1)
	const zones = "public\n  interfaces: sw0\ntrusted\n  interfaces: br0"
	const rules = "trusted|port=8443/tcp\npublic|port=64123/tcp\n"
	for _, tc := range []struct {
		name, move, after string
		apply, rollback   int
	}{
		{"stable", "0", zones, 1, 0},
		{"bridge before apply", "2", "public\n  interfaces: sw0 br0", 0, 0},
		{"source before persistence", "3", strings.Replace(zones, "sw0", "sw0\n  sources: ipset:extra", 1), 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPendingFirewalldFixture(t, script)
			for _, path := range []string{f.rules, f.rules + ".runtime"} {
				f.write(t, path, rules)
			}
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", zones)
			t.Setenv("SYSWARDEN_MOVE_AT", tc.move)
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", tc.after)
			verification := minimalVerificationPlan(0)
			runner := newFakeNFTRunner(verification)
			var plan *linuxWrapperReconciliationPlan
			_, err := applyNftablesPolicyWithWrappers(t.Context(), runner, f.directory, minimalNftRules(), nil, verification,
				func() error {
					var e error
					plan, e = prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{pendingTestPort}, []string{"sw0"})
					return e
				},
				func() error { return reattestLinuxWrapperPlan(plan) },
				func() error { return reconcileLinuxFirewallWrapperPlan(plan) })
			receipt := linuxWrapperStateVersion + "\n"
			if tc.move != "0" {
				receipt += pendingTestReceipt
				if err == nil || !strings.Contains(err.Error(), "bindings in firewalld port zone") || strings.Contains(err.Error(), "ipset:extra") {
					t.Fatal("late scope change was missed or disclosed")
				}
			} else if err != nil {
				t.Fatal("safe retirement failed", err)
			}
			if runner.mainApplyCalls != tc.apply || runner.rollbackApplyCalls != tc.rollback {
				t.Fatal("scope change detected at the wrong transaction boundary")
			}
			f.assertNoMutation(t)
			for path, want := range map[string]string{f.receipt: receipt, f.rules: rules, f.rules + ".runtime": rules} {
				if got := string(readRootedTestFile(t, path)); got != want {
					t.Fatal("unexpected ownership or administrator permission change")
				}
			}
		})
	}
}

func TestStalePendingFirewalldPortNftTransactionBoundaries_SW_FW_001(t *testing.T) {
	for _, mode := range []string{"success", "precommit appearance", "postapply appearance", "postcommit appearance", "nft failure"} {
		t.Run(mode, func(t *testing.T) {
			f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
			if strings.Contains(mode, "appearance") {
				t.Setenv("SYSWARDEN_QUERY_SEQUENCE_FILE", filepath.Join(f.directory, "probes"))
				probe := "3"
				if mode == "postapply appearance" {
					probe = "5"
				} else if mode == "postcommit appearance" {
					probe = "7"
				}
				t.Setenv("SYSWARDEN_OPERATOR_APPEAR_QUERY", probe)
			}
			verification := minimalVerificationPlan(0)
			runner := newFakeNFTRunner(verification)
			if mode == "nft failure" {
				runner.applyErr = errors.New("injected nft commit failure")
			}
			var plan *linuxWrapperReconciliationPlan
			_, err := applyNftablesPolicyWithWrappers(context.Background(), runner, f.directory, minimalNftRules(), nil, verification,
				func() error {
					var e error
					plan, e = prepareLinuxFirewallWrapperReconciliation(nil, nil)
					return e
				},
				func() error { return reattestLinuxWrapperPlan(plan) },
				func() error { return reconcileLinuxFirewallWrapperPlan(plan) })
			wantReceipt := linuxWrapperStateVersion + "\n" + pendingTestReceipt
			if mode == "success" {
				if err != nil || runner.mainApplyCalls != 1 {
					t.Fatalf("verified recovery failed: %v", err)
				}
				wantReceipt = linuxWrapperStateVersion + "\n"
			} else if err == nil {
				t.Fatal("failed transaction reported success")
			}
			if mode == "precommit appearance" && runner.mainApplyCalls != 0 {
				t.Fatal("changed preflight committed nftables")
			}
			if mode == "postapply appearance" && (runner.mainApplyCalls != 1 || runner.rollbackApplyCalls != 1 || !strings.Contains(err.Error(), "preserved the previous ruleset")) {
				t.Fatalf("pre-persistence rollback outcome was lost: %v", err)
			}
			if mode == "postcommit appearance" && (runner.mainApplyCalls != 1 || runner.rollbackApplyCalls != 0 || !strings.Contains(err.Error(), "committed")) {
				t.Fatalf("committed firewall outcome was lost: %v", err)
			}
			if got := string(readRootedTestFile(t, f.receipt)); got != wantReceipt {
				t.Fatalf("unexpected receipt after %s: %q", mode, got)
			}
			f.assertNoMutation(t)
		})
	}
}

func TestFirewalldReconciliationRechecksOrdinaryOwnership(t *testing.T) {
	const header = linuxWrapperStateVersion + "\n"
	const owned = "firewalld\tport\t64123\twork\towned\n"
	const other = "firewalld\tport\t64124\twork\towned\n"
	const rules = "trusted|port=8443/tcp\nwork|port=64123/tcp\n"
	for _, tc := range []struct {
		name, before, after string
		ports               []string
	}{
		{"ownership withdrawn before removal", header + owned, header + pendingTestReceipt, nil},
		{"receipt disappeared before removal", header + owned, "", nil},
		{"receipt appeared after preflight", "", header + other, []string{pendingTestPort}},
		{"desired pending port gained ownership", header + pendingTestReceipt, header + owned, []string{pendingTestPort}},
		{"another port added", header + owned, header + owned + other, []string{pendingTestPort}},
		{"migration status changed", zonedLinuxWrapperStateVersion + "\nfirewalld\tport\t64123\twork\n", header + owned, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", "work\n  interfaces: sw0\ncontainer\n  interfaces: br-test")
			for _, path := range []string{f.rules, f.rules + ".runtime"} {
				f.write(t, path, rules)
			}
			setReceipt := func(content string) {
				t.Helper()
				if content != "" {
					f.write(t, f.receipt, content)
				} else if err := os.Remove(f.receipt); err != nil {
					t.Fatal(err)
				}
			}
			setReceipt(tc.before)
			plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, tc.ports, []string{"sw0"})
			if err != nil || len(plan.absentPending) != 0 {
				t.Fatal("ordinary preflight failed", err)
			}
			setReceipt(tc.after)
			if err := reconcileLinuxFirewallWrapperPlan(plan); err == nil || !strings.Contains(err.Error(), "ownership state changed") {
				t.Fatal("stale ownership survived reconciliation", err)
			}
			f.assertNoMutation(t)
			for _, path := range []string{f.rules, f.rules + ".runtime"} {
				if got := string(readRootedTestFile(t, path)); got != rules {
					t.Fatal("refusal changed existing permissions")
				}
			}
			if tc.after == "" {
				if _, err := os.Lstat(f.receipt); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("refusal restored a withdrawn receipt")
				}
			} else if got := string(readRootedTestFile(t, f.receipt)); got != tc.after {
				t.Fatal("refusal overwrote changed ownership")
			}
		})
	}
}

func TestFirewalldLateReceiptChangePreventsPromotion(t *testing.T) {
	// Simulate an independent receipt update after the runtime write.
	// Keep both the pending record and the added ownership entry intact.
	const extra = "firewalld\tport\t64124\twork\towned\n"
	const hook = `if [ "$permanent" = "0" ]; then
            printf 'firewalld\tport\t64124\twork\towned\n' >> "${state%/*}/ownership.state"
        fi
        selector="$zone|${argument#--add-}"`
	script := strings.Replace(statefulFirewalldWrapperTestScript, `selector="$zone|${argument#--add-}"`, hook, 1)
	f := newPendingFirewalldFixture(t, script)
	t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", "work\n  interfaces: sw0")
	if err := applyLinuxFirewallWrappers(nil, []string{pendingTestPort}); err == nil || !strings.Contains(err.Error(), "ownership state changed") {
		t.Fatal("late receipt change did not stop pending promotion", err)
	}
	if got := string(readRootedTestFile(t, f.receipt)); got != linuxWrapperStateVersion+"\n"+pendingTestReceipt+extra {
		t.Fatal("final write replaced changed receipt")
	}
	for _, path := range []string{f.rules, f.rules + ".runtime"} {
		if got := string(readRootedTestFile(t, path)); got != "trusted|port=8443/tcp\nwork|port=64123/tcp\n" {
			t.Fatal("late refusal lost administrator or pending permission")
		}
	}
}

func TestFirewalldStopsBeforeUnapprovedRuntimeChange(t *testing.T) {
	const zones = "work\n  interfaces: sw0\npublic\n  interfaces: br-test"
	const other = "trusted|port=8443/tcp\npublic|port=64123/tcp\n"
	const selected = "work|port=64123/tcp\n"
	const header = linuxWrapperStateVersion + "\n"
	const owned = "firewalld\tport\t64123\twork\towned\n"
	for _, change := range []string{"bridge joins", "ownership withdrawn"} {
		t.Run(change, func(t *testing.T) {
			script := statefulFirewalldWrapperTestScript
			if change == "ownership withdrawn" {
				// Replace the receipt during the final runtime presence query.
				const hook = `if [ "$permanent" = "0" ]; then
            printf '%s\n' "$SYSWARDEN_TEST_HEADER" > "${state%/*}/ownership.state"
        fi
        selector="$zone|${argument#--query-}"`
				script = strings.Replace(script, `selector="$zone|${argument#--query-}"`, hook, 1)
				t.Setenv("SYSWARDEN_TEST_HEADER", linuxWrapperStateVersion)
			}
			f := newPendingFirewalldFixture(t, script)
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", zones)
			ports := []string{pendingTestPort}
			wantPermanent, wantRuntime := other+selected, other
			wantReceipt, wantError := header+pendingTestReceipt, "interface bindings"
			if change == "bridge joins" {
				t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "probes"))
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_SWITCH_AT", "5")
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT_AFTER", "work\n  interfaces: sw0 br-test")
			} else {
				f.write(t, f.receipt, header+owned)
				ports = nil
				wantPermanent, wantRuntime = other, other+selected
				wantReceipt, wantError = header, "ownership state changed"
			}
			f.write(t, f.rules, wantRuntime)
			f.write(t, f.rules+".runtime", wantRuntime)
			plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, ports, []string{"sw0"})
			if err != nil {
				t.Fatal(err)
			}
			if err := reconcileLinuxFirewallWrapperPlan(plan); err == nil || !strings.Contains(err.Error(), wantError) {
				t.Fatal("late scope or receipt change did not stop reconciliation", err)
			}
			for path, want := range map[string]string{f.rules: wantPermanent, f.rules + ".runtime": wantRuntime, f.receipt: wantReceipt} {
				if got := string(readRootedTestFile(t, path)); got != want {
					t.Fatalf("unexpected state after partial reconciliation: %q", got)
				}
			}
		})
	}
}

func TestFirewalldPreservesPortAppearingDuringFinalZoneProbe(t *testing.T) {
	const runtimeAdd = "firewall-cmd --zone=work --add-port=64123/tcp"
	const permission = "work|port=64123/tcp\n"
	const admin = "trusted|port=8443/tcp\n"
	for _, tc := range []struct {
		name, diagnostic string
	}{
		{"existing port reports success", ""},
		{"warning despite success", "Warning: ALREADY_ENABLED"},
		{"ambiguous diagnostic", "unexpected diagnostic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A duplicate add can exit successfully without creating a rule.
			const hook = `if [ "$permanent" = "0" ]; then
            if [ -n "$SYSWARDEN_TEST_DIAGNOSTIC" ]; then
                printf '%s\n' "$selector" >> "$runtime"
                printf '%s\n' "$SYSWARDEN_TEST_DIAGNOSTIC" >&2
            fi
            printf 'success\n'
            exit 0
        fi
        printf '%s\n' "$selector" >> "$target"`
			script := strings.Replace(statefulFirewalldWrapperTestScript, `printf '%s\n' "$selector" >> "$target"
        printf 'success\n'`, hook+"\n"+`        printf 'success\n'`, 1)
			if tc.diagnostic == "" {
				const appear = `if [ "$probe" = "5" ]; then
            printf 'work|port=64123/tcp\n' >> "$runtime"
        fi`
				script = strings.Replace(script, `probe=$((probe + 1))`, `probe=$((probe + 1))`+"\n"+appear, 1)
			}
			f := newPendingFirewalldFixture(t, script)
			t.Setenv("SYSWARDEN_TEST_DIAGNOSTIC", tc.diagnostic)
			t.Setenv("SYSWARDEN_ACTIVE_ZONE_SEQUENCE_FILE", filepath.Join(f.directory, "probes"))
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", "work\n  interfaces: sw0")
			err := applyLinuxFirewallWrappers(nil, []string{pendingTestPort})
			if err == nil {
				t.Fatal("administrator permission was promoted to owned")
			}
			calls := string(readRootedTestFile(t, f.log))
			if tc.diagnostic == "" {
				if !strings.Contains(err.Error(), "appeared after the ownership preflight") || strings.Contains(calls, runtimeAdd) {
					t.Fatal("runtime permission was added again after the zone probe", err)
				}
			} else if !strings.Contains(err.Error(), "unambiguous success") || strings.Contains(err.Error(), tc.diagnostic) ||
				!strings.Contains(calls, runtimeAdd) {
				t.Fatal("ambiguous response was accepted or disclosed", err)
			}
			if err := applyLinuxFirewallWrappers(nil, nil); err == nil {
				t.Fatal("pending ownership authorized removal")
			}
			if got := string(readRootedTestFile(t, f.receipt)); got != linuxWrapperStateVersion+"\n"+pendingTestReceipt {
				t.Fatal("pending attribution changed")
			}
			for _, name := range []string{f.rules, f.rules + ".runtime"} {
				if got := string(readRootedTestFile(t, name)); got != admin+permission {
					t.Fatal("unattributed permission or unrelated rule changed")
				}
			}
		})
	}
}

func TestFirewalldRemovalNeedsVerifiedMembershipAndSuccess(t *testing.T) {
	const receipt = linuxWrapperStateVersion + "\nfirewalld\tport\t64123\twork\towned\n"
	const admin = "public|port=64123/tcp\ntrusted|port=8443/tcp\n"
	const both = admin + "work|port=64123/tcp\n"
	const query = `selector="$zone|${argument#--query-}"`
	const remove = `selector="$zone|${argument#--remove-}"`
	for _, tc := range []struct {
		name, point, hook string
		changed           bool
	}{
		{"false positive", query, `printf 'no\n'; exit 0`, false},
		{"unconfirmed absence", query, `printf 'private diagnostic\n'; exit 1`, false},
		{"ambiguous removal", remove, `printf 'private diagnostic\n' >&2`, true},
		{"ambiguous postcheck", query, `if [ -f "$state.changed" ]; then printf 'private diagnostic\n'; exit 1; fi`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := strings.Replace(statefulFirewalldWrapperTestScript, tc.point, tc.point+"\n        "+tc.hook, 1)
			if tc.name == "ambiguous postcheck" {
				script = strings.Replace(script, remove, remove+`
        : > "$state.changed"`, 1)
			}
			f := newPendingFirewalldFixture(t, script)
			f.write(t, f.receipt, receipt)
			f.write(t, f.rules, both)
			f.write(t, f.rules+".runtime", both)
			err := applyLinuxFirewallWrappers(nil, nil)
			if err == nil || !strings.Contains(err.Error(), "ambiguous") || strings.Contains(err.Error(), "private diagnostic") {
				t.Fatal("uncertain response accepted or disclosed")
			}
			permanent := both
			if tc.changed {
				permanent = admin
			} else {
				f.assertNoMutation(t)
			}
			for path, want := range map[string]string{f.rules: permanent, f.rules + ".runtime": both, f.receipt: receipt} {
				if string(readRootedTestFile(t, path)) != want {
					t.Fatal("ambiguous response lost ownership evidence or changed an unrelated permission")
				}
			}
		})
	}
}

func TestFirewalldRuntimeWriteRequiresStablePermanentPolicy(t *testing.T) {
	const header = linuxWrapperStateVersion + "\n"
	const admin = "public|port=64123/tcp\ntrusted|port=8443/tcp\n"
	const both = admin + "work|port=64123/tcp\n"
	const selector = `selector="$zone|${argument#--query-}"`
	const hook = `
        if [ "$permanent" = "0" ] && [ -f "$state.changed" ]; then
            if [ "$SYSWARDEN_TEST_SECOND_QUERY" = "yes" ] && [ ! -f "$state.queried" ]; then
                : > "$state.queried"
            else
                printf '%s' "$SYSWARDEN_TEST_RESTORED" > "$state"
            fi
        fi`
	for _, tc := range []struct{ name, operation, second string }{
		{"add", "add", "no"},
		{"remove", "remove", "no"},
		{"add during second query", "add", "yes"},
		{"remove during second query", "remove", "yes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			operation := tc.operation
			t.Setenv("SYSWARDEN_TEST_SECOND_QUERY", tc.second)
			script := strings.Replace(statefulFirewalldWrapperTestScript, selector, selector+hook, 1)
			write := `selector="$zone|${argument#--` + operation + `-}"`
			script = strings.Replace(script, write, write+"\n        : > \"$state.changed\"", 1)
			f := newPendingFirewalldFixture(t, script)
			t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", "work\n  interfaces: sw0")
			initial, receipt := admin, header+pendingTestReceipt
			ports := []string{pendingTestPort}
			if operation == "remove" {
				initial, receipt = both, header+"firewalld\tport\t64123\twork\towned\n"
				ports = nil
			}
			t.Setenv("SYSWARDEN_TEST_RESTORED", initial)
			f.write(t, f.receipt, receipt)
			f.write(t, f.rules, initial)
			f.write(t, f.rules+".runtime", initial)
			err := applyLinuxFirewallWrappers(nil, ports)
			if err == nil || !strings.Contains(err.Error(), "permanent policy changed") {
				t.Fatal("runtime operation did not stop after permanent restoration", err)
			}
			if strings.Contains(string(readRootedTestFile(t, f.log)), "firewall-cmd --zone=work --"+operation+"-") {
				t.Fatal("sent a runtime change after permanent restoration")
			}
			for path, want := range map[string]string{f.rules: initial, f.rules + ".runtime": initial, f.receipt: receipt} {
				if string(readRootedTestFile(t, path)) != want {
					t.Fatal("lost the restored policy or ownership receipt")
				}
			}
		})
	}
}

func TestFirewalldRemovalRechecksExactPermission(t *testing.T) {
	const receipt = linuxWrapperStateVersion + "\nfirewalld\tport\t64123\twork\towned\n"
	const admin = "public|port=64123/tcp\ntrusted|port=8443/tcp\n"
	const both = admin + "work|port=64123/tcp\n"
	const query = `selector="$zone|${argument#--query-}"`
	const hook = `
        if [ "$permanent" = "$SYSWARDEN_TEST_SCOPE" ]; then
            if [ -f "$state.queried" ]; then
                target="$runtime"
                [ "$permanent" = "1" ] && target="$state"
                printf '%s' "$SYSWARDEN_TEST_REMAINING" > "$target"
            fi
            : > "$state.queried"
        fi`
	for _, scope := range []string{"permanent", "runtime"} {
		t.Run(scope, func(t *testing.T) {
			f := newPendingFirewalldFixture(t, strings.Replace(statefulFirewalldWrapperTestScript, query, query+hook, 1))
			f.write(t, f.receipt, receipt)
			f.write(t, f.rules, both)
			f.write(t, f.rules+".runtime", both)
			t.Setenv("SYSWARDEN_TEST_REMAINING", admin)
			t.Setenv("SYSWARDEN_TEST_SCOPE", "1")
			wantRuntime := both
			if scope == "runtime" {
				t.Setenv("SYSWARDEN_TEST_SCOPE", "0")
				wantRuntime = admin
			}
			err := applyLinuxFirewallWrappers(nil, nil)
			if err == nil || !strings.Contains(err.Error(), "permission changed before removal") {
				t.Fatal("withdrawal was not detected before dispatch", err)
			}
			calls := string(readRootedTestFile(t, f.log))
			if strings.Contains(calls, "firewall-cmd --zone=work --remove-") {
				t.Fatal("runtime removal followed a withdrawal")
			}
			if scope == "permanent" {
				f.assertNoMutation(t)
			}
			for path, want := range map[string]string{f.rules: admin, f.rules + ".runtime": wantRuntime, f.receipt: receipt} {
				if string(readRootedTestFile(t, path)) != want {
					t.Fatal("withdrawal lost administrator policy or ownership evidence")
				}
			}
		})
	}
}

func TestFirewalldReceiptRequiresFinalPermission(t *testing.T) {
	const header = linuxWrapperStateVersion + "\n"
	const admin = "public|port=64123/tcp\ntrusted|port=8443/tcp\n"
	const both = admin + "work|port=64123/tcp\n"
	const zones = `if [ "$1" = "--get-zones" ]; then`
	const hook = `
    if [ -f "$state.changed" ]; then
        target="$runtime"
        [ "$SYSWARDEN_TEST_SCOPE" = "permanent" ] && target="$state"
        printf '%s' "$SYSWARDEN_TEST_RESTORED" > "$target"
    fi`
	for _, operation := range []string{"add", "remove"} {
		for _, scope := range []string{"permanent", "runtime"} {
			t.Run(operation+"/"+scope, func(t *testing.T) {
				script := strings.Replace(statefulFirewalldWrapperTestScript, zones, zones+hook, 1)
				write := `selector="$zone|${argument#--` + operation + `-}"`
				script = strings.Replace(script, write, write+`
        if [ "$permanent" = "0" ]; then : > "$state.changed"; fi`, 1)
				f := newPendingFirewalldFixture(t, script)
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", "work\n  interfaces: sw0")
				t.Setenv("SYSWARDEN_TEST_SCOPE", scope)
				initial, changed, receipt := admin, both, header+pendingTestReceipt
				ports := []string{pendingTestPort}
				if operation == "remove" {
					initial, changed, receipt = both, admin, header+"firewalld\tport\t64123\twork\towned\n"
					ports = nil
				}
				f.write(t, f.receipt, receipt)
				f.write(t, f.rules, initial)
				f.write(t, f.rules+".runtime", initial)
				t.Setenv("SYSWARDEN_TEST_RESTORED", initial)
				err := applyLinuxFirewallWrappers(nil, ports)
				if err == nil || !strings.Contains(err.Error(), "permission changed before ownership update") {
					t.Fatal("late scope change did not stop the ownership update", err)
				}
				for name, path := range map[string]string{"permanent": f.rules, "runtime": f.rules + ".runtime"} {
					want := changed
					if name == scope {
						want = initial
					}
					if string(readRootedTestFile(t, path)) != want {
						t.Fatal("reconciler rewrote an intervening change or an unrelated permission")
					}
				}
				if string(readRootedTestFile(t, f.receipt)) != receipt {
					t.Fatal("ownership changed after an inconsistent final observation")
				}
			})
		}
	}
}

func TestFirewalldReplayRejectsLatePermissionWithdrawal(t *testing.T) {
	const header = linuxWrapperStateVersion + "\n"
	const admin = "public|port=64123/tcp\ntrusted|port=8443/tcp\n"
	const both = admin + "work|port=64123/tcp\n"
	const query = `selector="$zone|${argument#--query-}"`
	const zones = `if [ "$1" = "--get-zones" ]; then`
	// Each unchanged rule is queried once in preflight or ensure and
	// once in final verification before the last zone inspection.
	script := strings.Replace(statefulFirewalldWrapperTestScript, query, query+`
        if [ "$permanent" = "0" ]; then
            if [ -f "$state.queried" ]; then : > "$state.withdraw"; fi
            : > "$state.queried"
        fi`, 1)
	script = strings.Replace(script, zones, zones+`
    if [ -f "$state.withdraw" ]; then
        target="$runtime"
        [ "$SYSWARDEN_TEST_SCOPE" = "permanent" ] && target="$state"
        printf '%s' "$SYSWARDEN_TEST_REMAINING" > "$target"
    fi`, 1)
	for _, owner := range []string{"owned", "external"} {
		for _, scope := range []string{"permanent", "runtime"} {
			t.Run(owner+"/"+scope, func(t *testing.T) {
				f := newPendingFirewalldFixture(t, script)
				t.Setenv("SYSWARDEN_ACTIVE_ZONES_OUTPUT", "work\n  interfaces: sw0\npublic\n  interfaces: br0")
				t.Setenv("SYSWARDEN_TEST_SCOPE", scope)
				t.Setenv("SYSWARDEN_TEST_REMAINING", admin)
				receipt := header
				if owner == "owned" {
					receipt += "firewalld\tport\t64123\twork\towned\n"
				}
				f.write(t, f.receipt, receipt)
				f.write(t, f.rules, both)
				f.write(t, f.rules+".runtime", both)
				plan, err := prepareLinuxFirewallWrapperReconciliationForInterfaces("keep", nil, []string{pendingTestPort}, []string{"sw0"})
				if err != nil {
					t.Fatal(err)
				}
				err = reconcileLinuxFirewallWrapperPlan(plan)
				if err == nil || !strings.Contains(err.Error(), "permission changed before ownership update") {
					t.Fatal("late withdrawal escaped replay verification", err)
				}
				f.assertNoMutation(t)
				for name, path := range map[string]string{"permanent": f.rules, "runtime": f.rules + ".runtime"} {
					want := both
					if name == scope {
						want = admin
					}
					if string(readRootedTestFile(t, path)) != want {
						t.Fatal("intervening or unrelated permission changed")
					}
				}
				if string(readRootedTestFile(t, f.receipt)) != receipt {
					t.Fatal("replay changed ownership")
				}
			})
		}
	}
}

func TestFirewalldRetirementRequiresActiveFrontend(t *testing.T) {
	f := newPendingFirewalldFixture(t, statefulFirewalldWrapperTestScript)
	const receipt = linuxWrapperStateVersion + "\nfirewalld\tport\t64123\twork\towned\n"
	f.write(t, f.receipt, receipt)
	plan, err := prepareLinuxFirewallWrapperReconciliation(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Model an inconsistent plan with a cleanup executable but no active
	// frontend. Neither a cleanup query nor an empty zone proves authority.
	plan.cleanupPaths["firewalld"] = plan.paths["firewalld"]
	delete(plan.paths, "firewalld")
	t.Setenv("PATH", t.TempDir())
	err = reconcileLinuxFirewallWrapperPlan(plan)
	if err == nil || !strings.Contains(err.Error(), "firewalld unavailable before ownership update") {
		t.Fatal("inactive frontend allowed retirement", err)
	}
	f.assertNoMutation(t)
	if string(readRootedTestFile(t, f.receipt)) != receipt {
		t.Fatal("lost ownership while the frontend was unavailable")
	}
}
