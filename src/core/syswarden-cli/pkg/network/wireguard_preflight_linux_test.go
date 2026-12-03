//go:build linux

package network

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syswarden-cli/config"
	"syswarden-cli/pkg/wireguardstate"
	"testing"
)

func TestReadOnlyPreflightAcceptsOnlyRepairableInactiveStaleTable_SW2_WG_001(t *testing.T) {
	previousNFTPreflight := wireGuardNFTActivationPreflight
	previousStalePreflight := wireGuardTokenizedNFTReadOnlyPreflight
	t.Cleanup(func() {
		wireGuardNFTActivationPreflight = previousNFTPreflight
		wireGuardTokenizedNFTReadOnlyPreflight = previousStalePreflight
	})

	provenanceMismatch := errors.New("existing WireGuard nftables table provenance mismatch")
	wireGuardNFTActivationPreflight = func(wireGuardNFTExpectation) error { return provenanceMismatch }
	staleCalls := 0
	wireGuardTokenizedNFTReadOnlyPreflight = func(identity wireguardstate.ServerConfigurationIdentity) error {
		staleCalls++
		if identity != exactWireGuardNFTIdentity() {
			t.Fatalf("stale preflight identity = %#v", identity)
		}
		return nil
	}
	expectation := wireGuardNFTExpectation{AllowExisting: true, Identity: exactWireGuardNFTIdentity()}
	if err := preflightWireGuardNFTState(expectation, wireGuardServiceState{}); err != nil {
		t.Fatalf("repairable inactive stale table = %v", err)
	}
	if staleCalls != 1 {
		t.Fatalf("inactive stale-table preflights = %d, want 1", staleCalls)
	}

	for name, baseline := range map[string]wireGuardServiceState{
		"active service":    {Active: true, Interface: true},
		"present interface": {Interface: true},
	} {
		t.Run(name, func(t *testing.T) {
			before := staleCalls
			err := preflightWireGuardNFTState(expectation, baseline)
			if !errors.Is(err, provenanceMismatch) || staleCalls != before {
				t.Fatalf("unsafe stale fallback: err=%v calls=%d want=%d", err, staleCalls, before)
			}
		})
	}
}

func TestRepairableInactiveStaleTablePreflightIsReadOnlyAndExact_SW2_WG_001(t *testing.T) {
	expected := exactWireGuardNFTIdentity()
	expected.OwnershipToken = strings.Repeat("b", 64)
	runner := &fakeWireGuardNFTRunner{
		tables: []fakeWireGuardNFTTable{{family: "inet", name: "syswarden_wg", handle: 7}},
		detail: exactWireGuardNFTJSON(),
	}
	if err := attestRepairableTokenizedWireGuardNFTTableWithRunner(runner, expected); err != nil {
		t.Fatal(err)
	}
	if len(runner.deleteCalls) != 0 {
		t.Fatalf("read-only stale preflight deleted nftables state: %v", runner.deleteCalls)
	}

	exact := string(exactWireGuardNFTJSON())
	marker := `,"comment":"syswarden-wg-v1:` + strings.Repeat("a", 64) + `"`
	for name, detail := range map[string]string{
		"unmarked":    strings.Replace(exact, marker, "", 1),
		"extra state": strings.Replace(exact, `"handle":7}`, `"handle":7,"flags":["owner"]}`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			candidate := &fakeWireGuardNFTRunner{
				tables: []fakeWireGuardNFTTable{{family: "inet", name: "syswarden_wg", handle: 7}},
				detail: []byte(detail),
			}
			if err := attestRepairableTokenizedWireGuardNFTTableWithRunner(candidate, expected); err == nil || len(candidate.deleteCalls) != 0 {
				t.Fatalf("unsafe table accepted: err=%v deletes=%v", err, candidate.deleteCalls)
			}
		})
	}
}

func TestDisabledPreflightAcceptsOwnedActiveStaleStateWithoutMutation_SW2_WG_001(t *testing.T) {
	harness, manifestBefore := prepareEnabledWireGuardForDisable(t, false)
	previousTokenizedPreflight := wireGuardTokenizedNFTReadOnlyPreflight
	t.Cleanup(func() { wireGuardTokenizedNFTReadOnlyPreflight = previousTokenizedPreflight })
	provenanceMismatch := errors.New("existing WireGuard nftables table provenance mismatch")
	wireGuardNFTActivationPreflight = func(expectation wireGuardNFTExpectation) error {
		if !expectation.AllowExisting || expectation.RequirePresent {
			t.Fatalf("disabled nftables expectation = %#v", expectation)
		}
		return provenanceMismatch
	}
	tokenizedCalls := 0
	wireGuardTokenizedNFTReadOnlyPreflight = func(identity wireguardstate.ServerConfigurationIdentity) error {
		tokenizedCalls++
		if identity.OwnershipToken != strings.Repeat("a", 64) || identity.ActiveInterface != "ens3" {
			t.Fatalf("disabled stale-table identity = %#v", identity)
		}
		return nil
	}

	stateBefore := harness.serviceState
	if err := PreflightWireguard(); err != nil {
		t.Fatalf("disabled active stale-table preflight: %v", err)
	}
	if tokenizedCalls != 1 || harness.serviceState != stateBefore || harness.rollbackCalls != 0 || harness.nftCleanupCalls != 0 {
		t.Fatalf(
			"disabled preflight mutated state: tokenized=%d state=%#v rollback=%d cleanup=%d",
			tokenizedCalls, harness.serviceState, harness.rollbackCalls, harness.nftCleanupCalls,
		)
	}
	manifestAfter, err := wireguardstate.ReadAndVerify(
		harness.root, networkTestUID(t), networkTestGID(t),
	)
	if err != nil || !reflect.DeepEqual(manifestAfter, manifestBefore) {
		t.Fatalf("disabled preflight changed manifest: before=%#v after=%#v err=%v", manifestBefore, manifestAfter, err)
	}
}

func TestDisabledPreflightRefusesUnattestedTableWithoutMutation_SW2_WG_001(t *testing.T) {
	harness, _ := prepareEnabledWireGuardForDisable(t, false)
	previousTokenizedPreflight := wireGuardTokenizedNFTReadOnlyPreflight
	t.Cleanup(func() { wireGuardTokenizedNFTReadOnlyPreflight = previousTokenizedPreflight })
	provenanceMismatch := errors.New("existing WireGuard nftables table provenance mismatch")
	unmarked := errors.New("table has no exact tokenized ownership marker")
	wireGuardNFTActivationPreflight = func(wireGuardNFTExpectation) error { return provenanceMismatch }
	wireGuardTokenizedNFTReadOnlyPreflight = func(wireguardstate.ServerConfigurationIdentity) error {
		return unmarked
	}

	stateBefore := harness.serviceState
	err := PreflightWireguard()
	if err == nil || !errors.Is(err, provenanceMismatch) || !errors.Is(err, unmarked) {
		t.Fatalf("disabled unattested-table preflight = %v", err)
	}
	if !strings.Contains(err.Error(), "sudo syswarden recover-wireguard") {
		t.Fatalf("disabled unattested-table preflight omits the explicit read-only recovery path: %v", err)
	}
	if harness.serviceState != stateBefore || harness.rollbackCalls != 0 || harness.nftCleanupCalls != 0 {
		t.Fatalf(
			"disabled refusal mutated state: state=%#v rollback=%d cleanup=%d",
			harness.serviceState, harness.rollbackCalls, harness.nftCleanupCalls,
		)
	}
}

func TestDisabledPreflightRefusesUnownedRuntimeWithoutMutation_SW2_WG_001(t *testing.T) {
	for name, state := range map[string]wireGuardServiceState{
		"active":       {Alpine: false, Active: true, Enabled: true, Interface: true},
		"enabled only": {Alpine: false, Enabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			harness := installWireGuardTransactionHarness(t)
			config.GlobalConfig.EnableWG = false
			harness.serviceState = state
			wireGuardNFTActivationPreflight = func(wireGuardNFTExpectation) error {
				t.Fatal("nftables absence was inspected after unowned runtime refusal")
				return nil
			}

			err := PreflightWireguard()
			if err == nil || !strings.Contains(err.Error(), "without an ownership manifest") {
				t.Fatalf("unowned disabled runtime preflight = %v", err)
			}
			if harness.serviceState != state || harness.rollbackCalls != 0 || harness.nftCleanupCalls != 0 {
				t.Fatalf(
					"unowned runtime refusal mutated state: state=%#v rollback=%d cleanup=%d",
					harness.serviceState, harness.rollbackCalls, harness.nftCleanupCalls,
				)
			}
		})
	}
}

func testPreflightWireguardLeavesPendingTransactionUntouched(t *testing.T, enabled bool) {
	t.Helper()
	previousConfig := config.GlobalConfig
	previousRoot := wireGuardFilesystemRoot
	previousBackendPreflight := wireGuardFirewallBackendPreflight
	previousManagerState := wireGuardManagerRuntimeState
	previousServiceInspector := wireGuardServiceInspector
	previousNFTPreflight := wireGuardNFTActivationPreflight
	t.Cleanup(func() {
		config.GlobalConfig = previousConfig
		wireGuardFilesystemRoot = previousRoot
		wireGuardFirewallBackendPreflight = previousBackendPreflight
		wireGuardManagerRuntimeState = previousManagerState
		wireGuardServiceInspector = previousServiceInspector
		wireGuardNFTActivationPreflight = previousNFTPreflight
	})

	root := t.TempDir()
	wireguardDirectory := filepath.Join(root, "etc", "wireguard")
	if err := os.MkdirAll(wireguardDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wireguardDirectory, 0700); err != nil { // #nosec G302 -- owner-only mode secures the private WireGuard fixture directory
		t.Fatal(err)
	}
	transactionPath := filepath.Join(root, strings.TrimPrefix(wireguardstate.TransactionPath, "/"))
	const transactionSentinel = "pending-transaction-must-remain-byte-exact\n"
	if err := os.WriteFile(transactionPath, []byte(transactionSentinel), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(transactionPath)
	if err != nil {
		t.Fatal(err)
	}

	config.GlobalConfig = &config.Config{EnableWG: enabled, FirewallBackend: "nftables"}
	wireGuardFilesystemRoot = root
	wireGuardFirewallBackendPreflight = func(string) error { return nil }
	wireGuardManagerRuntimeState = func() (string, error) {
		t.Fatal("service-manager inspection ran after pending transaction refusal")
		return "", nil
	}
	wireGuardServiceInspector = func() (wireGuardServiceState, error) {
		t.Fatal("service inspection ran after pending transaction refusal")
		return wireGuardServiceState{}, nil
	}
	wireGuardNFTActivationPreflight = func(wireGuardNFTExpectation) error {
		t.Fatal("nftables inspection ran after pending transaction refusal")
		return nil
	}

	err = PreflightWireguard()
	if err == nil || !strings.Contains(err.Error(), "transaction") || !strings.Contains(err.Error(), "requires recovery") {
		t.Fatalf("pending transaction preflight = %v", err)
	}
	afterWire, readErr := os.ReadFile(transactionPath) // #nosec G304 -- transactionPath is the fixed journal beneath the private test root
	after, statErr := os.Stat(transactionPath)
	if readErr != nil || statErr != nil {
		t.Fatalf("pending transaction disappeared: read=%v stat=%v", readErr, statErr)
	}
	if string(afterWire) != transactionSentinel || !os.SameFile(before, after) ||
		before.Mode() != after.Mode() || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("read-only preflight changed pending transaction: before=%#v after=%#v content=%q", before, after, afterWire)
	}
}

func TestPreflightWireguardLeavesPendingTransactionUntouched_SW2_WG_001(t *testing.T) {
	for name, enabled := range map[string]bool{"enabled": true, "disabled": false} {
		t.Run(name, func(t *testing.T) {
			testPreflightWireguardLeavesPendingTransactionUntouched(t, enabled)
		})
	}
}

func TestDisabledMinimalSystemdWireGuardRequiresIndependentAbsence(t *testing.T) {
	missing := errors.New("systemd enablement returned not-found")
	unproven := errors.New("independent absence was not proven")
	for _, tc := range []struct {
		name                                    string
		owned, alpine, enabled, ordinarySuccess bool
		absenceError                            error
		wantCalls                               int
		wantError                               bool
	}{
		{name: "minimal missing optional tools", wantCalls: 1},
		{name: "unproven missing runtime", absenceError: unproven, wantCalls: 1, wantError: true},
		{name: "owned runtime remains strict", owned: true, wantError: true},
		{name: "enabled selection remains strict", enabled: true, wantError: true},
		{name: "OpenRC remains independent", alpine: true, wantError: true},
		{name: "ordinary inactive service needs no fallback", ordinarySuccess: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var harness *wireGuardTransactionHarness
			if tc.owned {
				harness, _ = prepareEnabledWireGuardForDisable(t, false)
			} else {
				harness = installWireGuardTransactionHarness(t)
			}
			config.GlobalConfig.EnableWG = tc.enabled
			wireGuardIsAlpine = func() bool { return tc.alpine }
			old := wireGuardAbsentSystemdRuntimeInspector
			t.Cleanup(func() { wireGuardAbsentSystemdRuntimeInspector = old })
			calls, nftReads := 0, 0
			wireGuardAbsentSystemdRuntimeInspector = func() error { calls++; return tc.absenceError }
			wireGuardServiceInspector = func() (wireGuardServiceState, error) {
				if tc.ordinarySuccess {
					return wireGuardServiceState{}, nil
				}
				return wireGuardServiceState{}, missing
			}
			wireGuardAbsentOpenRCServiceInspector = func() (wireGuardServiceState, error) { return wireGuardServiceState{}, missing }
			wireGuardNFTActivationPreflight = func(expectation wireGuardNFTExpectation) error {
				nftReads++
				if expectation != (wireGuardNFTExpectation{}) {
					t.Fatalf("absence accepted owned nftables expectation: %#v", expectation)
				}
				return nil
			}
			state := harness.serviceState
			activations := harness.activationCalls
			err := PreflightWireguard()
			if calls != tc.wantCalls || (err != nil) != tc.wantError {
				t.Fatalf("absence calls=%d, error=%v", calls, err)
			}
			if tc.absenceError != nil && (!errors.Is(err, missing) || !errors.Is(err, unproven)) {
				t.Fatalf("inspection failures not retained: %v", err)
			}
			if tc.wantError && nftReads != 0 {
				t.Fatal("failed runtime inspection reached firewall acceptance")
			}
			if !tc.wantError && nftReads != 1 {
				t.Fatal("missing runtime bypassed reserved firewall inspection")
			}
			if harness.serviceState != state || harness.activationCalls != activations || harness.rollbackCalls != 0 || harness.nftCleanupCalls != 0 {
				t.Fatal("read-only preflight changed runtime")
			}
		})
	}
}

func TestDisabledMinimalSystemdWireGuardRechecksOwnershipAndFirewall(t *testing.T) {
	for _, changed := range []string{"ownership", "firewall"} {
		t.Run(changed, func(t *testing.T) {
			harness := installWireGuardTransactionHarness(t)
			config.GlobalConfig.EnableWG = false
			fixture, err := os.OpenRoot(harness.root)
			if err != nil {
				t.Fatal(err)
			}
			defer fixture.Close()
			old := wireGuardAbsentSystemdRuntimeInspector
			t.Cleanup(func() { wireGuardAbsentSystemdRuntimeInspector = old })
			wireGuardServiceInspector = func() (wireGuardServiceState, error) {
				return wireGuardServiceState{}, errors.New("optional tools absent")
			}
			wireGuardAbsentSystemdRuntimeInspector = func() error {
				if changed == "ownership" {
					if err := fixture.Mkdir("etc/wireguard", 0700); err != nil {
						t.Fatal(err)
					}
					if err := fixture.WriteFile("etc/wireguard/wg-syswarden.conf", []byte("independent concurrent state\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			}
			firewallErr := errors.New("reserved table remains")
			nftReads := 0
			wireGuardNFTActivationPreflight = func(wireGuardNFTExpectation) error { nftReads++; return firewallErr }
			err = PreflightWireguard()
			if err == nil {
				t.Fatal("ownership or firewall change bypassed preflight")
			}
			if changed == "ownership" {
				wire, readErr := fixture.ReadFile("etc/wireguard/wg-syswarden.conf")
				if nftReads != 0 || readErr != nil || string(wire) != "independent concurrent state\n" || !strings.Contains(err.Error(), "ownership changed") {
					t.Fatalf("new ownership was not retained: %v %v", err, readErr)
				}
			} else if nftReads != 1 || !errors.Is(err, firewallErr) {
				t.Fatalf("reserved firewall evidence lost: %v", err)
			}
			if harness.activationCalls != 0 || harness.rollbackCalls != 0 || harness.nftCleanupCalls != 0 {
				t.Fatal("read-only refusal changed runtime")
			}
		})
	}
}
