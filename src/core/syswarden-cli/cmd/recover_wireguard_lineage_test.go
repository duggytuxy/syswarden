package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"syswarden-cli/pkg/network"
	"syswarden-cli/pkg/wireguardstate"
	"testing"
)

func TestWireGuardLineageCommandRequiresSeparateApprovalAndPreservesCompletionMeaning(t *testing.T) {
	oldInspect, oldApply := inspectWireGuardLineageRetirement, applyWireGuardLineageRetirement
	t.Cleanup(func() { inspectWireGuardLineageRetirement, applyWireGuardLineageRetirement = oldInspect, oldApply })
	calls := 0
	plan := network.WireGuardLineageRetirementPlan{Schema: "syswarden-wireguard-lineage-retirement-plan-v1", State: "pending", Lineage: wireguardstate.LineageRetirementSnapshot{State: "pending"}, RuntimeActivationPending: true, SafeToApply: true}
	digest, err := network.WireGuardLineageRetirementSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	inspectWireGuardLineageRetirement = func(context.Context) (network.WireGuardLineageRetirementPlan, error) { calls++; return plan, nil }
	applyWireGuardLineageRetirement = func(_ context.Context, approved string) (network.WireGuardLineageRetirementPlan, error) {
		calls++
		if approved != digest {
			t.Fatal("wrong archival approval forwarded")
		}
		return plan, nil
	}
	invalid := [][]string{{"--apply"}, {"--plan-sha256", digest}, {"--migrate-owned-policy"}, {"--assess-owned-policy"}, {"--retire-legacy-wg0"}, {"--migrate-legacy-wg-syswarden"}}
	for _, flags := range invalid {
		c := newRecoverWireGuardCommand()
		c.SetArgs(append([]string{"--retire-owned-lineage"}, flags...))
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		if err := c.Execute(); err == nil {
			t.Fatal("ambiguous archival authority admitted", flags)
		}
	}
	if calls != 0 {
		t.Fatal("rejected flags reached host")
	}
	for _, apply := range []bool{false, true} {
		c := newRecoverWireGuardCommand()
		flags := []string{"--retire-owned-lineage"}
		if apply {
			flags = append(flags, "--apply", "--plan-sha256", digest)
		}
		var output bytes.Buffer
		c.SetOut(&output)
		c.SetErr(&output)
		c.SetArgs(flags)
		if err := c.Execute(); err != nil {
			t.Fatal(err)
		}
		text := output.String()
		if !strings.Contains(text, "--retire-owned-lineage --apply --plan-sha256 "+digest) || !strings.Contains(text, "never activates the VPN") || strings.Contains(text, "durably retained") {
			t.Fatal("pending archival meaning lost", text)
		}
	}
	plan.State, plan.Lineage.State = "complete", "complete"
	completedDigest, err := network.WireGuardLineageRetirementSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	applyWireGuardLineageRetirement = func(_ context.Context, approved string) (network.WireGuardLineageRetirementPlan, error) {
		if approved != completedDigest {
			t.Fatal("wrong completion approval")
		}
		return plan, nil
	}
	c := newRecoverWireGuardCommand()
	var output bytes.Buffer
	c.SetOut(&output)
	c.SetErr(&output)
	c.SetArgs([]string{"--retire-owned-lineage", "--apply", "--plan-sha256", completedDigest})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "durably retained in private archives") || !strings.Contains(output.String(), "A fresh installation must still pass its own") {
		t.Fatal("completion granted installation authority", output.String())
	}
	sentinel := errors.New("archival custody changed")
	inspectWireGuardLineageRetirement = func(context.Context) (network.WireGuardLineageRetirementPlan, error) {
		return network.WireGuardLineageRetirementPlan{}, sentinel
	}
	c = newRecoverWireGuardCommand()
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	c.SetArgs([]string{"--retire-owned-lineage"})
	if err := c.Execute(); !errors.Is(err, sentinel) {
		t.Fatal("filesystem refusal discarded", err)
	}
}
