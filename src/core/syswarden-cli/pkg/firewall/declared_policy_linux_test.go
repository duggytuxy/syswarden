package firewall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"syswarden-cli/config"
)

func declaredTransportConfig() *config.Config {
	return &config.Config{FirewallPolicyMode: config.DeclaredPolicyMode, OperatorPolicy: config.OperatorPolicyConfig{Rules: []config.OperatorPolicyRule{
		{ID: "application", Family: config.OperatorPolicyFamilyIPv4, Direction: config.OperatorPolicyDirectionIngress, Protocol: config.OperatorPolicyProtocolTCP, DestinationPort: 8443, Source: "192.0.2.0/24", Action: config.OperatorPolicyActionAccept},
	}}}
}

func TestDeclaredRulesRemainScopedAcrossListenerChanges(t *testing.T) {
	c := declaredTransportConfig()
	calls := 0
	var chain string
	for _, listeners := range [][]string{nil, {"8443", "8081"}, nil} {
		discover := func() ([]string, []string) { calls++; return listeners, nil }
		tcp, udp, err := discoverHostPorts(c, "22", "", discover)
		if err != nil || len(tcp)+len(udp) != 0 || calls != 0 {
			t.Fatalf("unscoped discovery: %v %v %v", tcp, udp, err)
		}
		compiled, err := compileOperatorPolicy(c.OperatorPolicy.Rules)
		if err != nil || !strings.Contains(compiled.chain, "192.0.2.0/24") || !strings.Contains(compiled.chain, "tcp dport 8443") || chain != "" && compiled.chain != chain {
			t.Fatalf("scope drift: %q %v", compiled.chain, err)
		}
		chain = compiled.chain
	}
	for _, mode := range []string{"lists", "host", "", "invalid"} {
		c.FirewallPolicyMode = mode
		calls = 0
		tcp, _, err := discoverHostPorts(c, "22", "", func() ([]string, []string) { calls++; return []string{"8081"}, nil })
		if (err != nil) != (mode == "invalid") || (calls == 1) != (mode == "host" || mode == "") || len(tcp) != calls {
			t.Fatalf("unexpected discovery for %q", mode)
		}
	}
}

func TestDeclaredPolicyPreservesDedicatedServicesAndFrontendBoundaries(t *testing.T) {
	c := declaredTransportConfig()
	c.LANMode = true
	c.HoneyPorts = "9200, 9201"
	for _, port := range []uint16{22, 9400, 9200, 9201, 62026, 62027} {
		c.OperatorPolicy.Rules[0].DestinationPort = port
		if _, _, err := discoverHostPorts(c, "22", "9400", nil); err == nil {
			t.Fatalf("accepted reserved TCP port %d", port)
		}
	}
	c.OperatorPolicy.Rules[0].Protocol = config.OperatorPolicyProtocolUDP
	c.OperatorPolicy.Rules[0].DestinationPort = 9200
	if _, _, err := discoverHostPorts(c, "22", "9400", nil); err != nil {
		t.Fatal(err)
	}
	compiled, err := compileOperatorPolicy(c.OperatorPolicy.Rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"firewalld", "ufw"} {
		if validateOperatorPolicyWrapperCompatibility(compiled, map[string]string{name: "active"}) == nil {
			t.Fatalf("allowed overlapping authority with %s", name)
		}
	}
	c.OperatorPolicy.Rules = nil
	if _, _, err := discoverHostPorts(c, "22", "", nil); err == nil {
		t.Fatal("empty policy fell back to discovery")
	}
}

func TestDeclaredAuditRejectsDriftAndGenerationChanges(t *testing.T) {
	plan := operatorPolicyPostcheckPlan(t)
	expected := plan.operatorPolicy
	layer := enforcementLayer{path: "matched", inet: nftVerificationJSON(plan, 0)}
	if got := layer.declaredStatus(&expected); got != "matched" {
		t.Fatalf("exact rules: %s", got)
	}
	expected.rules[2].destinationPort++
	if got := layer.declaredStatus(&expected); got != "mismatch" {
		t.Fatalf("changed transport: %s", got)
	}
	expected.rules[2].destinationPort--
	layer.inet = []byte("{")
	if got := layer.declaredStatus(&expected); got != "unknown" {
		t.Fatalf("malformed rules: %s", got)
	}
	f := newEnforcementFixture(t)
	factory := func(string) (nftCommandRunner, error) { return f, nil }
	for _, change := range []bool{false, true} {
		f.commands = nil
		reads := 0
		witness := func(context.Context) (*nftListReadback, error) {
			reads++
			v := f.before
			if change && reads == 2 {
				v.Generation++
			}
			return &v, nil
		}
		got, err := observePolicyStructureWith(t.Context(), f.lock, factory, witness, &expected)
		if reads != 2 || len(f.commands) != 3 {
			t.Fatal("audit did not reuse one generation-bound read")
		}
		if change {
			if err == nil || got.Generation != 0 || got.Declared != "" {
				t.Fatal("retained superseded observation")
			}
		} else if err != nil || got.Input != "matched" || got.Declared != "mismatch" {
			t.Fatalf("missing operator chain: %+v %v", got, err)
		}
	}
}

func TestConfiguredFirewallStatusRequiresAttestedMode(t *testing.T) {
	const rule = `
[[operator_policy.rules]]
id = "application"
family = "ipv4"
direction = "ingress"
protocol = "tcp"
destination_port = 8443
source = "192.0.2.0/24"
action = "accept"
`
	for _, mode := range []string{config.DeclaredPolicyMode, "host"} {
		t.Run(mode, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "config")
			if err := config.InitializeDefaults(root); err != nil {
				t.Fatal(err)
			}
			dir, err := os.OpenRoot(root)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			module := "[network]\npolicy_mode = \"" + mode + "\"\n" + rule
			if err := dir.WriteFile("modules/99-user.toml", []byte(module), 0600); err != nil {
				t.Fatal(err)
			}
			policy, err := config.CaptureActivationPolicy(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			c, err := policy.Configuration(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			changed := false
			read := func(expected *operatorPolicyVerification) (FirewallStructure, error) {
				calls++
				if (expected != nil) != (mode == config.DeclaredPolicyMode) {
					t.Fatal("status selected the wrong comparison")
				}
				if changed {
					c.FirewallPolicyMode = "lists"
				}
				return FirewallStructure{Generation: 7}, nil
			}
			if got, err := observeConfiguredFirewallStructureWith(t.Context(), c, read); err != nil || got.Generation != 7 || calls != 1 {
				t.Fatal("stable source refused", err)
			}
			c.FirewallPolicyMode = "host"
			if mode == "host" {
				c.FirewallPolicyMode = "lists"
			}
			if got, err := observeConfiguredFirewallStructureWith(t.Context(), c, read); err != errEnforcementUnavailable || got != (FirewallStructure{}) || calls != 1 {
				t.Fatal("mode drift reached status acquisition")
			}
			c.FirewallPolicyMode = mode
			changed = true
			if got, err := observeConfiguredFirewallStructureWith(t.Context(), c, read); err != errEnforcementUnavailable || got != (FirewallStructure{}) || calls != 2 {
				t.Fatal("late mode drift released a status")
			}
		})
	}
}
