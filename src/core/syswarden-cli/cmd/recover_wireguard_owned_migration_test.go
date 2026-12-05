package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"syswarden-cli/pkg/network"
	"testing"
)

func TestOwnedWireGuardMigrationCommandRequiresExactSeparateApproval(t *testing.T) {
	oldInspect, oldApply := inspectOwnedWireGuardMigration, applyOwnedWireGuardMigration
	t.Cleanup(func() { inspectOwnedWireGuardMigration, applyOwnedWireGuardMigration = oldInspect, oldApply })
	plan := network.OwnedWireGuardMigration{Schema: "syswarden-owned-wireguard-inactive-migration-v1", State: "ready", RuntimeActivationPending: true, SafeToApply: true}
	digest, err := network.OwnedWireGuardMigrationSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	inspected, applied := 0, 0
	inspectOwnedWireGuardMigration = func(context.Context) (network.OwnedWireGuardMigration, error) { inspected++; return plan, nil }
	applyOwnedWireGuardMigration = func(_ context.Context, got string) (network.OwnedWireGuardMigration, error) {
		applied++
		if got != digest {
			t.Fatal("wrong plan forwarded")
		}
		completed := plan
		completed.State = "complete"
		return completed, nil
	}
	for _, args := range [][]string{{"--migrate-owned-policy", "--apply"}, {"--migrate-owned-policy", "--plan-sha256", digest}, {"--migrate-owned-policy", "--assess-owned-policy"}, {"--migrate-owned-policy", "--retire-legacy-wg0"}, {"--migrate-owned-policy", "--migrate-legacy-wg-syswarden"}} {
		c := newRecoverWireGuardCommand()
		c.SetArgs(args)
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		if err := c.Execute(); err == nil {
			t.Fatal("ambiguous authorization accepted", args)
		}
	}
	if inspected != 0 || applied != 0 {
		t.Fatal("refusal reached host")
	}
	for _, apply := range []bool{false, true} {
		c := newRecoverWireGuardCommand()
		var out bytes.Buffer
		c.SetOut(&out)
		c.SetErr(&out)
		args := []string{"--migrate-owned-policy"}
		if apply {
			args = append(args, "--apply", "--plan-sha256", digest)
		}
		c.SetArgs(args)
		if err := c.Execute(); err != nil {
			t.Fatal(err)
		}
		if apply {
			if !strings.Contains(out.String(), "VPN activation and traffic validation remain separate.") {
				t.Fatal("missing activation boundary")
			}
		} else if !strings.Contains(out.String(), "--migrate-owned-policy --apply --plan-sha256 "+digest) {
			t.Fatal("missing exact plan")
		}
	}
	if inspected != 1 || applied != 1 {
		t.Fatal("wrong host invocation count")
	}
	sentinel := errors.New("native custody unavailable")
	inspectOwnedWireGuardMigration = func(context.Context) (network.OwnedWireGuardMigration, error) {
		return network.OwnedWireGuardMigration{}, sentinel
	}
	c := newRecoverWireGuardCommand()
	c.SetArgs([]string{"--migrate-owned-policy"})
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	if err := c.Execute(); !errors.Is(err, sentinel) {
		t.Fatal("lost refusal", err)
	}
}

func TestOwnedWireGuardMigrationCommandPendingSystemdPhaseDoesNotClaimCompletion(t *testing.T) {
	oldApply := applyOwnedWireGuardMigration
	t.Cleanup(func() { applyOwnedWireGuardMigration = oldApply })
	inner := network.OwnedSystemdWireGuardMigration{Schema: "syswarden-owned-systemd-wireguard-inactive-migration-v1", State: "reload-service-mask", RuntimeActivationPending: true, SafeToApply: true}
	plan := network.OwnedWireGuardMigration{Schema: "syswarden-owned-wireguard-inactive-migration-v1", State: inner.State, Systemd: &inner, RuntimeActivationPending: true, SafeToApply: true}
	next, err := network.OwnedWireGuardMigrationSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	approved := strings.Repeat("a", 64)
	applyOwnedWireGuardMigration = func(_ context.Context, got string) (network.OwnedWireGuardMigration, error) {
		if got != approved {
			t.Fatal("wrong phase approval forwarded")
		}
		return plan, nil
	}
	c := newRecoverWireGuardCommand()
	var output bytes.Buffer
	c.SetOut(&output)
	c.SetErr(&output)
	c.SetArgs([]string{"--migrate-owned-policy", "--apply", "--plan-sha256", approved})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	if !strings.Contains(text, "Review the new plan") || !strings.Contains(text, "--plan-sha256 "+next) || !strings.Contains(text, "migration completion and activation are not yet established") || strings.Contains(text, "Inactive policy migration completed.") {
		t.Fatal("successful intermediate phase misrepresented as complete", text)
	}
}
