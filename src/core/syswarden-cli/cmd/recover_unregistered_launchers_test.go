package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"syswarden-cli/pkg/system"
	"testing"
)

func TestRecoverUnregisteredLaunchersRequiresSeparateExactConfirmation(t *testing.T) {
	oldInspect, oldApply := inspectUnregisteredLauncherRetirement, applyUnregisteredLauncherRetirement
	t.Cleanup(func() {
		inspectUnregisteredLauncherRetirement, applyUnregisteredLauncherRetirement = oldInspect, oldApply
	})
	plan := system.UnregisteredLauncherRetirementPlan{Schema: "syswarden-unregistered-launcher-retirement/v1", Authority: "operator-reviewed-alias-retention-without-creation-provenance"}
	digest, err := system.UnregisteredLauncherRetirementPlanSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	inspections, applications := 0, 0
	inspectUnregisteredLauncherRetirement = func(ctx context.Context) (system.UnregisteredLauncherRetirementPlan, error) {
		inspections++
		return plan, ctx.Err()
	}
	applyUnregisteredLauncherRetirement = func(ctx context.Context, got string) (string, error) {
		applications++
		if got != digest {
			t.Fatal("approval digest changed")
		}
		return "/var/backups/syswarden-unregistered-launchers-v1/fixture", ctx.Err()
	}
	for _, extra := range [][]string{
		{"--confirm-exclusive-launchers"}, {"--apply", "--plan-sha256", digest},
		{"--confirm-exclusive-launchers", "--apply"}, {"--plan-sha256", digest},
		{"--retain-legacy-ui"}, {"--confirm-exclusive-ha-state"}, {"--historical-inputs", "other"},
		{"--confirm-exclusive-launchers", "--apply", "--plan-sha256", strings.ToUpper(digest)},
		{"--confirm-exclusive-launchers", "--apply", "--plan-sha256", digest, "--confirm-operator-iptables"},
	} {
		command := newRecoverRemovalCommand()
		command.SetArgs(append([]string{"--retire-unregistered-launchers"}, extra...))
		command.SetOut(&bytes.Buffer{})
		command.SetErr(&bytes.Buffer{})
		if err := command.Execute(); err == nil {
			t.Fatal("incomplete or unrelated approval accepted", extra)
		}
	}
	if inspections != 0 || applications != 0 {
		t.Fatal("invalid input reached host operations")
	}
	for _, apply := range []bool{false, true} {
		output := &bytes.Buffer{}
		command := newRecoverRemovalCommand()
		args := []string{"--retire-unregistered-launchers"}
		if apply {
			args = append(args, "--confirm-exclusive-launchers", "--apply", "--plan-sha256", digest)
		}
		command.SetArgs(args)
		command.SetOut(output)
		if err := command.Execute(); err != nil {
			t.Fatal(err)
		}
		if apply {
			if applications != 1 || !strings.Contains(output.String(), "/opt/syswarden/bin/syswarden-cli uninstall") {
				t.Fatal("missing absolute continuation")
			}
		} else {
			for _, required := range []string{digest, "no other consumer", "stops managed product services", "does not establish creation ownership", "--confirm-exclusive-launchers"} {
				if !strings.Contains(output.String(), required) {
					t.Fatal("missing explicit effect", required)
				}
			}
		}
	}
	if inspections != 1 || applications != 1 {
		t.Fatal("unexpected additional host operation")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	command := newRecoverRemovalCommand()
	command.SetContext(ctx)
	command.SetArgs([]string{"--retire-unregistered-launchers"})
	command.SetOut(&bytes.Buffer{})
	if err := command.Execute(); !errors.Is(err, context.Canceled) {
		t.Fatal("inspection lost cancellation", err)
	}
}
