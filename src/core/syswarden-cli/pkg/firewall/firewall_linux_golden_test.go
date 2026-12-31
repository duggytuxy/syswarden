//go:build linux

package firewall

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"syswarden-cli/config"
)

const (
	actContainerIsolationEnvironment   = "SYSWARDEN_ACT_CONTAINER_ISOLATION"
	actContainerIsolationMarker        = "security-audit-v1"
	bubblewrapTempDirHelperEnvironment = "SYSWARDEN_BUBBLEWRAP_TMPDIR_HELPER"
	linuxFirewallHelperEnvironment     = "SYSWARDEN_LINUX_FIREWALL_GOLDEN_HELPER"
	linuxFirewallHelperStarted         = "SYSwarden firewall golden helper started"
	linuxFirewallTargetDirectory       = "/etc/syswarden"
	linuxFirewallTargetFile            = "/etc/syswarden/syswarden.nft"
	linuxFirewallFakeNFTAppliedMarker  = "/tmp/syswarden-firewall-golden-applied"
	// This documentation prefix is consumed only by the isolated fake nft helper.
	// It is never committed to a kernel ruleset.
	linuxFirewallFakeASNIPv4Prefix = "192.0.2.128/25"
)

func TestNftablesRulesGolden_SW_QA_001(t *testing.T) {
	if os.Getenv(linuxFirewallHelperEnvironment) == "1" {
		fmt.Println(linuxFirewallHelperStarted)
		runLinuxFirewallGoldenHelper(t)
		return
	}

	var got []byte
	if actContainerIsolationRequested() {
		got = runActContainerFirewallGolden(t)
	} else {
		got = runBubblewrapFirewallGolden(t)
	}
	if bytes.Contains(got, []byte("236379")) {
		t.Fatal("SW-FW-004 regression: generated nftables rules contain concatenated honeyports")
	}
	if bytes.Count(got, []byte("tcp dport { 23, 6379 }")) != 2 {
		t.Fatal("generated nftables rules do not preserve honeyports 23 and 6379 as two distinct values")
	}
	if bytes.Contains(got, []byte("ct state new tcp dport { 443, 2222")) {
		t.Fatal("the detected SSH listener bypassed SSH-only source policy")
	}
	if bytes.Count(got, []byte("\tchain operator-policy {\n")) != 1 {
		t.Fatal("generated nftables rules must contain exactly one operator-policy chain")
	}
	for _, legacy := range []struct {
		setName string
		entry   string
	}{
		{setName: "syswarden_geoip", entry: "203.0.113.0/24"},
		{setName: "syswarden_geoip6", entry: "2001:db8:3::/64"},
		{setName: "syswarden_zt_allowed", entry: "192.0.2.0/24"},
		{setName: "syswarden_zt_allowed6", entry: "2001:db8:1::/64"},
	} {
		assertNFTPopulationOmitsEntry(t, got, legacy.setName, legacy.entry)
	}
	dispatchAndCatchAll := []byte(operatorPolicyDispatchRule() + "\t\tct state new limit rate 2/second burst 5 packets log prefix \"[SYSWARDEN-BLOCK] [CATCH-ALL] \"\n")
	if !bytes.Contains(got, dispatchAndCatchAll) {
		t.Fatal("operator-policy dispatch is not immediately before the product catch-all")
	}
	structuralRules := got
	if populationStart := bytes.Index(structuralRules, []byte("add element ")); populationStart >= 0 {
		structuralRules = structuralRules[:populationStart]
	}

	wantPath := filepath.Join("..", "..", "..", "..", "..", "testdata", "firewall", "nftables-v4.04.0.nft")
	if !bytes.HasSuffix(structuralRules, []byte("\n\n")) || bytes.HasSuffix(structuralRules, []byte("\n\n\n")) {
		t.Fatal("nftables output must end with exactly one blank separator line")
	}
	if os.Getenv("SYSWARDEN_UPDATE_CONTRACT_GOLDENS") == "1" {
		fixture := structuralRules[:len(structuralRules)-1]
		if err := os.WriteFile(wantPath, fixture, 0600); err != nil { // #nosec G703 -- wantPath is a fixed repository fixture behind the explicit golden-update gate
			t.Fatalf("update nftables golden: %v", err)
		}
		return
	}
	want, err := os.ReadFile(wantPath) // #nosec G304 -- wantPath is a fixed repository fixture
	if err != nil {
		t.Fatalf("read nftables golden: %v", err)
	}
	if !bytes.HasSuffix(want, []byte("\n")) || bytes.HasSuffix(want, []byte("\n\n")) {
		t.Fatal("nftables golden must end with one newline and no blank line at EOF")
	}
	wantRuntime := append(append([]byte(nil), want...), '\n')
	if !bytes.Equal(structuralRules, wantRuntime) {
		t.Fatalf("nftables rules changed; review and approve the complete golden diff before updating %s", wantPath)
	}
}

func assertNFTPopulationOmitsEntry(t *testing.T, rules []byte, setName, entry string) {
	t.Helper()
	for _, line := range bytes.Split(rules, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("add element ")) &&
			bytes.Contains(line, []byte(" "+setName+" { ")) &&
			bytes.Contains(line, []byte(entry)) {
			t.Fatalf("legacy country file entry %s reached authenticated set %s: %s", entry, setName, line)
		}
	}
}

func runBubblewrapFirewallGolden(t *testing.T) []byte {
	t.Helper()
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		requireOrSkipFirewallSandbox(t, "bubblewrap is not installed")
		return nil
	}
	root := t.TempDir()
	etcDir := filepath.Join(root, "etc")
	toolDir := filepath.Join(root, "tools")
	if err := os.MkdirAll(etcDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(toolDir, 0750); err != nil {
		t.Fatal(err)
	}
	writeLinuxFirewallTestTools(t, toolDir)
	if os.Getenv("SYSWARDEN_TEST_HA_SCOPE") != "" {
		writeRootedExecutableTestFile(t, filepath.Join(toolDir, "firewall-cmd"), []byte(statefulFirewalldWrapperTestScript))
	}

	command := exec.Command( // #nosec G204 G702 -- bwrap is resolved by LookPath and every command argument is a controlled test fixture
		bwrap,
		bubblewrapFirewallGoldenArguments(etcDir, toolDir)...,
	)
	if output, err := command.CombinedOutput(); err != nil {
		// Once the isolated helper starts, its failures are test failures even outside CI.
		if bytes.Contains(output, []byte(linuxFirewallHelperStarted)) {
			t.Fatalf("isolated firewall helper failed: %v\n%s", err, output)
		}
		requireOrSkipFirewallSandbox(t, string(output))
		return nil
	}

	gotPath := filepath.Join(etcDir, "syswarden", "syswarden.nft")
	if os.Getenv("SYSWARDEN_TEST_HA_SCOPE") == "unset" {
		if _, err := os.Lstat(gotPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("refused unscoped API selection published nftables policy")
		}
		return nil
	}
	got, err := os.ReadFile(gotPath) // #nosec G304 -- gotPath is inside the isolated test root
	if err != nil {
		t.Fatalf("read isolated nftables output: %v", err)
	}
	return got
}

func bubblewrapFirewallGoldenArguments(etcDir, toolDir string) []string {
	return bubblewrapFirewallHelperArguments(
		etcDir,
		toolDir,
		linuxFirewallHelperEnvironment,
		"^TestNftablesRulesGolden_SW_QA_001$",
	)
}

func bubblewrapFirewallHelperArguments(etcDir, toolDir, helperEnvironment, testPattern string) []string {
	// TestMain runs again in the helper. Keep its temporary state in the private
	// writable tmpfs instead of an inherited runner path under the read-only root.
	return []string{
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--bind", etcDir, "/etc",
		"--tmpfs", "/tmp",
		"--ro-bind", os.Args[0], "/tmp/syswarden-firewall.test",
		"--ro-bind", toolDir, "/tmp/test-tools",
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "GOTMPDIR", "/tmp",
		"--setenv", "PATH", "/tmp/test-tools",
		"--setenv", helperEnvironment, "1",
		"--", "/tmp/syswarden-firewall.test", "-test.run=" + testPattern,
	}
}

func TestBubblewrapFirewallGoldenTemporaryDirectoryContract_SW_QA_001(t *testing.T) {
	if os.Getenv(bubblewrapTempDirHelperEnvironment) == "1" {
		if got := os.Getenv("TMPDIR"); got != "/tmp" {
			t.Fatalf("bubblewrap helper TMPDIR = %q, want /tmp", got)
		}
		if got := os.Getenv("GOTMPDIR"); got != "/tmp" {
			t.Fatalf("bubblewrap helper GOTMPDIR = %q, want /tmp", got)
		}
		writeProbe := func(directory string) {
			t.Helper()
			path := filepath.Join(directory, "write-probe")
			if err := os.WriteFile(path, []byte("ok\n"), 0600); err != nil {
				t.Fatalf("write bubblewrap temporary-directory probe: %v", err)
			}
		}
		writeProbe(t.TempDir())
		directory, err := os.MkdirTemp("", "syswarden-bubblewrap-mkdir-")
		if err != nil {
			t.Fatalf("create bubblewrap temporary directory: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(directory) })
		writeProbe(directory)
		return
	}

	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		t.Fatalf("bubblewrap temporary-directory regression test requires bwrap: %v", err)
	}
	root := t.TempDir()
	etcDir := filepath.Join(root, "etc")
	toolDir := filepath.Join(root, "tools")
	if err := os.MkdirAll(etcDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(toolDir, 0750); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", "/proc/sys")
	t.Setenv("GOTMPDIR", "/sys")
	command := exec.Command( // #nosec G204 G702 -- bwrap is resolved by LookPath and every command argument is a controlled test fixture
		bwrap,
		bubblewrapFirewallHelperArguments(
			etcDir,
			toolDir,
			bubblewrapTempDirHelperEnvironment,
			"^TestBubblewrapFirewallGoldenTemporaryDirectoryContract_SW_QA_001$",
		)...,
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("bubblewrap temporary-directory regression helper failed: %v\n%s", err, string(output))
	}
}

func runActContainerFirewallGolden(t *testing.T) []byte {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("Act container firewall characterization requires the container root user")
	}
	if !runningInContainer() {
		t.Fatal("Act container firewall characterization requires a verified container marker")
	}
	if info, err := os.Lstat("/etc"); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("Act container /etc is not a real directory: %v", err)
	}
	if _, err := os.Lstat(linuxFirewallTargetDirectory); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			t.Fatalf("refusing to use pre-existing Act container path %s", linuxFirewallTargetDirectory)
		}
		t.Fatalf("inspect Act container firewall target: %v", err)
	}

	cleaned := false
	cleanup := func() error {
		if err := os.Remove(filepath.Join(linuxFirewallTargetDirectory, ".firewall-reload.lock")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove isolated nftables lock: %w", err)
		}
		if err := os.Remove(linuxFirewallTargetFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove isolated nftables file: %w", err)
		}
		if err := os.Remove(linuxFirewallTargetDirectory); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove isolated firewall directory: %w", err)
		}
		if _, err := os.Lstat(linuxFirewallTargetDirectory); !errors.Is(err, os.ErrNotExist) {
			if err == nil {
				return fmt.Errorf("isolated firewall directory still exists after cleanup")
			}
			return fmt.Errorf("verify isolated firewall cleanup: %w", err)
		}
		cleaned = true
		return nil
	}
	t.Cleanup(func() {
		if !cleaned {
			if err := cleanup(); err != nil {
				t.Errorf("Act container firewall cleanup: %v", err)
			}
		}
	})

	toolDir := filepath.Join(t.TempDir(), "tools")
	if err := os.Mkdir(toolDir, 0750); err != nil {
		t.Fatal(err)
	}
	writeLinuxFirewallTestTools(t, toolDir)
	testExecutable, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve firewall test executable: %v", err)
	}
	command := exec.Command( // #nosec G204 G702 -- the executable is the current test binary and all arguments and environment values are controlled fixtures
		testExecutable,
		"-test.run=^TestNftablesRulesGolden_SW_QA_001$",
	)
	command.Env = []string{
		"PATH=" + toolDir,
		linuxFirewallHelperEnvironment + "=1",
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Act container firewall helper failed: %v\n%s", err, string(output))
	}
	info, err := os.Lstat(linuxFirewallTargetFile)
	if err != nil {
		t.Fatalf("inspect Act container nftables output: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("Act container nftables output has unexpected type or mode: %s", info.Mode())
	}
	got, err := os.ReadFile(linuxFirewallTargetFile) // #nosec G304 -- the fixed file exists only inside the verified disposable Act container
	if err != nil {
		t.Fatalf("read Act container nftables output: %v", err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	return got
}

func actContainerIsolationRequested() bool {
	return os.Getenv("ACT") == "true" &&
		os.Getenv(actContainerIsolationEnvironment) == actContainerIsolationMarker
}

func runningInContainer() bool {
	for _, marker := range []string{"/run/.containerenv", "/.dockerenv"} {
		if info, err := os.Lstat(marker); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func runLinuxFirewallGoldenHelper(t *testing.T) {
	cleanupLists := writeLinuxFirewallListFixtures(t)
	defer cleanupLists()
	previous := config.GlobalConfig
	t.Cleanup(func() { config.GlobalConfig = previous })
	previousPreflight := firewallBackendPreflight
	previousNFTValidator := nftExecutableValidator
	t.Cleanup(func() {
		firewallBackendPreflight = previousPreflight
		nftExecutableValidator = previousNFTValidator
	})
	firewallBackendPreflight = func(backend string) error {
		if backend != "keep" {
			return fmt.Errorf("firewall golden helper received unexpected backend %q", backend)
		}
		return nil
	}
	nftExecutableValidator = func(path string) error {
		if path != "/tmp/test-tools/nft" {
			return fmt.Errorf("firewall golden helper received unexpected nft path %q", path)
		}
		return validateTestLinuxWrapperExecutable(path)
	}
	loaded := loadNoListsFirewallConfig(t)
	config.GlobalConfig = &config.Config{
		ListChoice: loaded.ListChoice,
		Interfaces: "eth-test0,eth-test1",
		SSHPort:    "2222",
		LANSubnets: "203.0.113.0/24",
		EnableGeo:  true,
		GeoCodes:   "be",
		GeoAllowed: "fr",
		EnableASN:  true,
		ASNList:    "AS64500",
		ASNAllowed: "AS64501",
		HAEnabled:  true,
		HAPeerPort: "62026",
		EnableWG:   true,
		WGSubnet:   "10.66.66.0/24",
		LANMode:    true,
		HoneyPorts: "23 6379",
		ArpProtect: false,
	}
	scopeFixture := os.Getenv("SYSWARDEN_TEST_HA_SCOPE")
	if scopeFixture != "" && scopeFixture != "unset" {
		config.GlobalConfig.HAFirewalldInterfaces = scopeFixture
	}
	applyErr := ApplyPolicies()
	if scopeFixture == "unset" {
		if applyErr == nil || !strings.Contains(applyErr.Error(), "multiple active interface-bound zones") {
			t.Fatalf("empty API scope inherited protected ingress: %v", applyErr)
		}
		for _, path := range []string{linuxFirewallTargetFile, linuxFirewallFakeNFTAppliedMarker, linuxWrapperStateFile, "/etc/scoped-rules", "/etc/scoped-rules.runtime"} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unscoped API refusal changed policy or ownership")
			}
		}
		return
	}
	if applyErr != nil {
		t.Fatalf("ApplyPolicies() in isolated sandbox: %v", applyErr)
	}
	if config.GlobalConfig.HAFirewalldInterfaces != "" {
		for _, path := range []string{"/etc/scoped-rules", "/etc/scoped-rules.runtime"} {
			body := string(readRootedTestFile(t, path))
			if strings.Count(body, "work|port=62026/tcp\n") != 1 || strings.Count(body, "|port=62026/tcp\n") != 1 {
				t.Fatalf("expected the API port only in the work zone in %s:\n%s", path, body)
			}
			if strings.Count(body, "trusted|source=203.0.113.0/24\n") != 1 {
				t.Fatalf("expected one trusted LAN source in %s:\n%s", path, body)
			}
		}
		rules, exists, _, err := readLinuxWrapperState(linuxWrapperStateFile)
		if err != nil || !exists {
			t.Fatalf("read scoped receipt: %v", err)
		}
		found := false
		for _, rule := range rules {
			if rule.kind == "port" {
				if rule.zone != "work" || rule.value != "62026" || rule.pending {
					t.Fatal("writer selected the external API zone")
				}
				found = true
			}
		}
		if !found {
			t.Fatal("writer did not reconcile the API permission")
		}
	}
	receipt, err := readOptionalNFTPolicyOwnership(filepath.Join(linuxFirewallTargetDirectory, nftPolicyOwnershipName))
	if err != nil {
		t.Fatal("ApplyPolicies did not leave a readable writer receipt", err)
	}
	source, err := readPrivateRootedNFTFile(linuxFirewallTargetFile, maximumNFTJournalFieldBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := currentNFTInputsFromOwnership(source, receipt); err != nil {
		t.Fatal("the actual writer did not bind its independent inputs", err)
	}
}

func writeLinuxFirewallListFixtures(t *testing.T) func() {
	t.Helper()
	if _, err := os.Lstat(linuxFirewallTargetDirectory); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			t.Fatalf("firewall helper refuses pre-existing path %s", linuxFirewallTargetDirectory)
		}
		t.Fatalf("inspect firewall helper target: %v", err)
	}
	listDirectory := filepath.Join(linuxFirewallTargetDirectory, "lists")
	if err := os.MkdirAll(listDirectory, 0750); err != nil {
		t.Fatal(err)
	}
	fixtures := map[string]string{
		"allowed_fr.ipv4":      "192.0.2.0/24\n",
		"allowed_fr.ipv6":      "2001:db8:1::/64\n",
		"allowed_AS64501.ipv4": "198.51.100.0/24\n",
		"allowed_AS64501.ipv6": "2001:db8:2::/64\n",
		"be.ipv4":              "203.0.113.0/24\n",
		"be.ipv6":              "2001:db8:3::/64\n",
		"AS64500.ipv4":         linuxFirewallFakeASNIPv4Prefix + "\n",
		"AS64500.ipv6":         "2001:db8:4::/64\n",
	}
	paths := make([]string, 0, len(fixtures))
	for name, content := range fixtures {
		path := filepath.Join(listDirectory, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	return func() {
		for _, path := range paths {
			_ = os.Remove(path)
		}
		_ = os.Remove(listDirectory)
	}
}

func requireOrSkipFirewallSandbox(t *testing.T, reason string) {
	t.Helper()
	if firewallSandboxRequired() {
		t.Fatalf("isolated firewall characterization is required but unavailable: %s", reason)
	}
	t.Skipf("isolated firewall characterization unavailable: %s", reason)
}

func firewallSandboxRequired() bool {
	return os.Getenv("CI") != "" ||
		os.Getenv("ACT") == "true" ||
		os.Getenv("SYSWARDEN_REQUIRE_FIREWALL_TESTS") == "1" ||
		os.Getenv("SYSWARDEN_REQUIRE_FIREWALL_SANDBOX") == "1"
}

func TestFirewallSandboxRequirementContract_SW_QA_001(t *testing.T) {
	keys := []string{
		"CI",
		"ACT",
		"SYSWARDEN_REQUIRE_FIREWALL_TESTS",
		"SYSWARDEN_REQUIRE_FIREWALL_SANDBOX",
	}
	tests := []struct {
		name  string
		key   string
		value string
		want  bool
	}{
		{name: "local development may skip"},
		{name: "CI is mandatory", key: "CI", value: "1", want: true},
		{name: "Act is mandatory", key: "ACT", value: "true", want: true},
		{name: "firewall gate is mandatory", key: "SYSWARDEN_REQUIRE_FIREWALL_TESTS", value: "1", want: true},
		{name: "legacy sandbox gate remains mandatory", key: "SYSWARDEN_REQUIRE_FIREWALL_SANDBOX", value: "1", want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, key := range keys {
				t.Setenv(key, "")
			}
			if test.key != "" {
				t.Setenv(test.key, test.value)
			}
			if got := firewallSandboxRequired(); got != test.want {
				t.Fatalf("firewallSandboxRequired() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestActContainerIsolationRequirementContract_SW_QA_001(t *testing.T) {
	tests := []struct {
		name   string
		act    string
		marker string
		want   bool
	}{
		{name: "disabled by default"},
		{name: "Act alone is insufficient", act: "true"},
		{name: "marker alone is insufficient", marker: actContainerIsolationMarker},
		{name: "wrong marker is rejected", act: "true", marker: "unexpected"},
		{name: "exact Act contract is accepted", act: "true", marker: actContainerIsolationMarker, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("ACT", test.act)
			t.Setenv(actContainerIsolationEnvironment, test.marker)
			if got := actContainerIsolationRequested(); got != test.want {
				t.Fatalf("actContainerIsolationRequested() = %t, want %t", got, test.want)
			}
		})
	}
}

func writeLinuxFirewallTestTools(t *testing.T, toolDir string) {
	t.Helper()
	if err := os.Remove(linuxFirewallFakeNFTAppliedMarker); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reset fake nftables apply marker: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(linuxFirewallFakeNFTAppliedMarker) })
	geo4, geo6, err := configuredAuthenticatedGeoIPPopulations("be", "syswarden_geoip", "syswarden_geoip6")
	if err != nil {
		t.Fatalf("prepare authenticated blocked GeoIP fixture: %v", err)
	}
	ztGeo4, ztGeo6, err := configuredAuthenticatedGeoIPPopulations("fr", "syswarden_zt_allowed", "syswarden_zt_allowed6")
	if err != nil {
		t.Fatalf("prepare authenticated strict-allow GeoIP fixture: %v", err)
	}
	zt4, err := mergeNFTAddressPopulations(
		"syswarden_zt_allowed",
		nftSetPopulation{name: "syswarden_zt_allowed", entries: []string{"198.51.100.0/24"}},
		ztGeo4,
	)
	if err != nil {
		t.Fatalf("merge strict-allow IPv4 fixture: %v", err)
	}
	zt6, err := mergeNFTAddressPopulations(
		"syswarden_zt_allowed6",
		nftSetPopulation{name: "syswarden_zt_allowed6", entries: []string{"2001:db8:2::/64"}},
		ztGeo6,
	)
	if err != nil {
		t.Fatalf("merge strict-allow IPv6 fixture: %v", err)
	}
	populations := []nftSetPopulation{
		{name: "syswarden_whitelist"},
		{name: "syswarden_whitelist6"},
		{name: "syswarden_whitelist_ports", kind: nftAddressPortPopulation},
		{name: "syswarden_whitelist_ports6", kind: nftAddressPortPopulation},
		{name: "syswarden_ssh_bypass", inetOnly: true},
		{name: "syswarden_ssh_bypass6", inetOnly: true},
		zt4,
		zt6,
		{name: "syswarden_blacklist"},
		{name: "syswarden_blacklist6"},
		geo4,
		geo6,
		{name: "syswarden_asn", entries: []string{linuxFirewallFakeASNIPv4Prefix}},
		{name: "syswarden_asn6", entries: []string{"2001:db8:4::/64"}},
	}
	emptyOperatorPolicy, err := compileOperatorPolicy(nil)
	if err != nil {
		t.Fatalf("compile empty operator policy verification fixture: %v", err)
	}
	verificationPlan := buildNftVerificationPlan(populations, false, emptyOperatorPolicy.verificationPlan())
	verificationPlan.generation = &nftPolicyGeneration{
		IPv6ControlPlane: ipv6ControlPlaneVersion, ForwardStrictAllow: strictAllowForwardVersion,
		Base: nftV4028PersistenceInputs{Interfaces: []string{"eth-test0", "eth-test1"}, Inet: nftInetTemplateInputs{Strict: true}},
	}
	// Runtime-owned ban sets are intentionally empty in this isolated generator
	// fixture. A negative cardinality in the verification plan means
	// existence-only, but the generic JSON helper uses placeholder strings for
	// that case; those are not valid firewall elements and must never masquerade
	// as a kernel snapshot.
	for key, count := range verificationPlan.sets {
		if count < 0 {
			verificationPlan.sets[key] = 0
		}
	}
	verificationJSON := string(nftVerificationJSON(verificationPlan, 0))
	nftScript := `#!/bin/sh
if [ "$*" = "-j list tables" ]; then
    if [ -f ` + linuxFirewallFakeNFTAppliedMarker + ` ]; then
        printf '%s\n' '{"nftables":[{"table":{"family":"inet","name":"syswarden"}},{"table":{"family":"netdev","name":"syswarden_hw_drop"}}]}'
    else
        printf '%s\n' '{"nftables":[]}'
    fi
    exit 0
fi
if [ "$*" = "-j list ruleset" ]; then
    if [ ! -f ` + linuxFirewallFakeNFTAppliedMarker + ` ]; then
        printf '%s\n' '{"nftables":[]}'
        exit 0
    fi
    /bin/cat <<'EOF'
` + verificationJSON + `
EOF
    exit 0
fi
if [ "$*" = "-f /proc/self/fd/4" ]; then
    : > ` + linuxFirewallFakeNFTAppliedMarker + `
    exit 0
fi
exit 0
`
	writeExecutable(t, filepath.Join(toolDir, "nft"), nftScript)
	writeExecutable(t, filepath.Join(toolDir, "sysctl"), "#!/bin/sh\nexit 0\n")
	writeExecutable(t, filepath.Join(toolDir, "ss"), `#!/bin/sh
/bin/cat <<'EOF'
Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port
tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:*
tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*
tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*
udp UNCONN 0 0 *:53 *:*
EOF
`)
}

func writeExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0700); err != nil { // #nosec G302 -- the owner-only test fixture must be executable inside the sandbox
		t.Fatal(err)
	}
}
