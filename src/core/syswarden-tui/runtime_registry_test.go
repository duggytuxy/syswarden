package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestActiveBlockRegistryDistinguishesRuntimeAndAttackEvidence(t *testing.T) {
	entries := []BannedIP{
		{IP: "192.0.2.10", Action: "BANNED", EnforcementState: "active", Jail: "native-runtime"},
		{IP: "192.0.2.11", Action: "BANNED", EnforcementState: "active", Jail: "ssh-auth"},
		{IP: "192.0.2.12", Action: "BANNED", EnforcementState: "deleted"},
		{IP: "192.0.2.13", Action: "BANNED", EnforcementState: "expired"},
		{IP: "192.0.2.14", Action: "BANNED", EnforcementState: "tombstoned"},
		{IP: "192.0.2.15", Action: "SHADOW-ALERT"},
		{IP: "192.0.2.16", Action: "BANNED", EnforcementState: "unknown"},
	}
	var output bytes.Buffer
	printActiveBlockRegistry(&output, entries)
	expected := "[ACTIVE BLOCK REGISTRY]\n - 192.0.2.10 | state=active | source=native-runtime\n - 192.0.2.11 | state=active | source=ssh-auth\n"
	if output.String() != expected {
		t.Fatalf("current registry includes a historical or unverified block: %s", output.String())
	}
	output.Reset()
	printActiveBlockRegistry(&output, entries[2:])
	if !strings.Contains(output.String(), "No active entries in the current registry snapshot.") {
		t.Fatal("empty current registry was not identified")
	}
}

func TestRegistryObservationRequiresExactReport(t *testing.T) {
	for _, spec := range []struct{ ip, action, state, want string }{
		{"192.0.2.1", "BANNED", "active", "BAN"},
		{"2001:db8::1", "BANNED", "active", "BAN"},
		{"192.0.2.1", "BANNED", "expired", "EXPIRED"},
		{"192.0.2.1", "BANNED", "deleted", "DELETED"},
		{"192.0.2.1", "BANNED", "tombstoned", "TOMBSTONED"},
		{"192.0.2.1", "BANNED", "absent", "ABSENT"},
		{"192.0.2.1", "BANNED", "other", "UNKNOWN"},
		{"192.0.2.1", "", "active", "UNKNOWN"},
		{"192.0.2.1", "DETECTED", "active", "UNKNOWN"},
		{"192.0.2.1", "SIMULATED-BAN", "active", "UNKNOWN"},
		{"192.0.2.1", "SHADOW-ALERT", "active", "UNKNOWN"},
		{"::ffff:192.0.2.1", "BANNED", "active", "UNKNOWN"},
		{"fe80::1%net", "BANNED", "active", "UNKNOWN"},
		{"192.0.2.1/32", "BANNED", "active", "UNKNOWN"},
		{"invalid", "BANNED", "active", "UNKNOWN"},
	} {
		entry := BannedIP{IP: spec.ip, Action: spec.action, EnforcementState: spec.state}
		if got := registryObservation(entry); got != spec.want {
			t.Fatalf("registry %+v got %s", spec, got)
		}
		var out bytes.Buffer
		printActiveBlockRegistry(&out, []BannedIP{entry})
		if strings.Contains(out.String(), "state=active") != (spec.want == "BAN") {
			t.Fatal("text and interactive registry disagree")
		}
	}
}
