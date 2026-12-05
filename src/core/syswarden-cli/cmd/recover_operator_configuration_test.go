package cmd

import (
	"bytes"
	"fmt"
	"strings"
	"syscall"
	"syswarden-cli/pkg/system"
	"testing"
)

func TestRecoverRemovalOperatorConfigurationRequiresIndependentReviewedSelection(t *testing.T) {
	oldInspect, oldApply := inspectOperatorConfigurationRetention, applyOperatorConfigurationRetention
	t.Cleanup(func() {
		inspectOperatorConfigurationRetention, applyOperatorConfigurationRetention = oldInspect, oldApply
	})
	plan := system.OperatorConfigurationRetentionPlan{
		Schema: "SYSWARDEN_OPERATOR_CONFIGURATION_RETENTION_V1", Authority: "explicit-operator-retention-at-original-paths",
		Files: []system.LegacyLogRetentionFile{{Path: "/etc/syswarden/config/modules/75-custom.toml", Identity: system.LegacyLogRetentionIdentity{Inode: 1, Mode: syscall.S_IFREG | 0600}, SHA256: strings.Repeat("a", 64)}},
	}
	digest, err := system.OperatorConfigurationRetentionPlanSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	inspections, applications := 0, 0
	inspectOperatorConfigurationRetention = func() (system.OperatorConfigurationRetentionPlan, error) {
		inspections++
		return plan, nil
	}
	applyOperatorConfigurationRetention = func(value string) (system.OperatorConfigurationRetentionPlan, string, error) {
		applications++
		if value != digest {
			return plan, "", fmt.Errorf("changed fixture decision")
		}
		return plan, "/var/backups/syswarden-retired-v1/operator-configuration/fixture.retention", nil
	}
	for _, extra := range [][]string{{"--apply"}, {"--plan-sha256", digest}, {"--retain-legacy-logs"}, {"--retire-legacy-fail2ban"}, {"--file-plan-sha256", digest}} {
		command := newRecoverRemovalCommand()
		command.SetArgs(append([]string{"--retain-operator-config"}, extra...))
		command.SetOut(&bytes.Buffer{})
		command.SetErr(&bytes.Buffer{})
		if err := command.Execute(); err == nil {
			t.Fatal("incomplete or conflicting configuration approval reached recovery")
		}
	}
	if inspections != 0 || applications != 0 {
		t.Fatal("invalid recovery flags reached host operations")
	}
	output := &bytes.Buffer{}
	command := newRecoverRemovalCommand()
	command.SetArgs([]string{"--retain-operator-config"})
	command.SetOut(output)
	if err := command.Execute(); err != nil || inspections != 1 || applications != 0 || !strings.Contains(output.String(), digest) || !strings.Contains(output.String(), "no deletion authority") {
		t.Fatal("dry run did not disclose its bounded preservation effect", err, output.String())
	}
	command = newRecoverRemovalCommand()
	command.SetArgs([]string{"--retain-operator-config", "--apply", "--plan-sha256", digest})
	command.SetOut(&bytes.Buffer{})
	if err := command.Execute(); err != nil || applications != 1 {
		t.Fatal("exact reviewed configuration decision was not delegated once", err)
	}
}

func TestRecoverOperatorConfigurationShowsPreservedFreshTemplateSeparately(t *testing.T) {
	original := inspectOperatorConfigurationRetention
	t.Cleanup(func() { inspectOperatorConfigurationRetention = original })
	plan := system.OperatorConfigurationRetentionPlan{
		Schema: "SYSWARDEN_OPERATOR_CONFIGURATION_RETENTION_V2", Authority: "explicit-operator-retention-at-original-paths",
		Files: []system.LegacyLogRetentionFile{},
		RetainedFreshTemplate: &system.RetainedFreshTemplateOrigin{
			File:            system.LegacyLogRetentionFile{Path: "/etc/syswarden/config/modules/99-user.toml", Identity: system.LegacyLogRetentionIdentity{Inode: 2, Mode: syscall.S_IFREG | 0600}, SHA256: strings.Repeat("b", 64), CreationProvenance: true},
			UserFingerprint: strings.Repeat("c", 64), MasterFingerprint: strings.Repeat("d", 64),
		},
	}
	inspectOperatorConfigurationRetention = func() (system.OperatorConfigurationRetentionPlan, error) { return plan, nil }
	digest, err := system.OperatorConfigurationRetentionPlanSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	output := &bytes.Buffer{}
	command := newRecoverRemovalCommand()
	command.SetOut(output)
	command.SetArgs([]string{"--retain-operator-config"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{`"files": []`, `"retained_fresh_template"`, `"creation_provenance": true`, "original empty SysWarden template", "--plan-sha256 " + digest} {
		if !strings.Contains(output.String(), text) {
			t.Fatalf("retention review omitted %q", text)
		}
	}
	for _, test := range []struct {
		name                string
		apply, postErase    bool
		wantRecoveryMessage bool
	}{
		{"installed review", false, false, false},
		{"installed apply", true, false, false},
		{"post-erase review", false, true, false},
		{"post-erase apply", true, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			output.Reset()
			if err := writeOperatorConfigurationRetention(command, plan, "fixture.retention", test.apply, test.postErase); err != nil {
				t.Fatal(err)
			}
			const reminder = "The APK registration was already absent. Remaining product artifacts require separate recovery."
			count := strings.Count(output.String(), reminder)
			if count > 1 || (count == 1) != test.wantRecoveryMessage {
				t.Fatalf("unexpected recovery reminder count %d", count)
			}
		})
	}
}
