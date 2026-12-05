package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syswarden-cli/config"
	"syswarden-cli/pkg/integration"
	"testing"

	"github.com/spf13/cobra"
)

// Pipeline tests supply package authority independently of the developer host.
func init() {
	checkAppliedCompletionForRemoval = func() (bool, error) { return false, nil }
	preflightSSHPolicyForRemoval = func() error { return nil }
	retireSSHPolicyEvidenceForRemoval = func() error { return nil }
	preflightUninstall = func() error { return nil }
	preflightHistoricalFail2banForRemoval = func() error { return nil }
	preflightAdministratorPolicyForRemoval = func() error { return nil }
	preflightKnownNFTPersistenceForRemoval = func() error { return nil }
	preflightHistoricalHostForRemoval = func() error { return nil }
	attestHistoricalHostRemovalComplete = func() error { return nil }
	removeExactJournaldFragmentForRemoval = func() error { return nil }
	attestRuntimeRetirementBeforeNativeErase = func() error { return nil }
	removePristineDefaultConfigurationForRemoval = func() error { return nil }
	retireRuntimeHistoryForRemoval = func() error { return nil }
	removeEmptyFirewallWrapperStateForRemoval = func() error { return nil }
	retireActivationStateForRemoval = func() error { return nil }
	retireCreatedProductLogsForRemoval = func() error { return nil }
	retireGeneratedListsForRemoval = func() error { return nil }
	retireCreatedUISnapshotsForRemoval = func() error { return nil }
}

func TestUninstallRefusesBeforeHostMutationWhenServicePreparationFails_SW2_FWBACKEND_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousIntegration := removeOwnedIntegrationArtifactsForRemoval
	previousSocket := attestRuntimeSocketsAbsentForRemoval
	previousPolicy := removeOwnedRsyslogSELinuxPolicyForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	previousUninstall := uninstallHostSystem
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removeOwnedIntegrationArtifactsForRemoval = previousIntegration
		attestRuntimeSocketsAbsentForRemoval = previousSocket
		removeOwnedRsyslogSELinuxPolicyForRemoval = previousPolicy
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
		uninstallHostSystem = previousUninstall
	})

	sentinel := errors.New("synthetic WireGuard stop failure")
	cronCalls := 0
	wireGuardCalls := 0
	cleanupCalls := 0
	uninstallCalls := 0
	beginRemoval = func() error { return nil }
	removeOwnedCronStateForRemoval = func() error { cronCalls++; return nil }
	prepareFirewallStateForRemoval = func() error { return sentinel }
	removeOwnedWireGuardStateForRemoval = func() error { wireGuardCalls++; return nil }
	cleanupFirewallStateForRemoval = func(context.Context) error {
		cleanupCalls++
		return nil
	}
	removePreparedServiceArtifacts = func() error { return nil }
	removePreparedFirewallRuntimeLock = func() error { return nil }
	uninstallHostSystem = func() error {
		uninstallCalls++
		return nil
	}
	err := uninstallCmd.RunE(uninstallCmd, nil)
	if err == nil || !errors.Is(err, sentinel) || !strings.Contains(err.Error(), "before managed firewall services are stopped") {
		t.Fatalf("uninstall preparation refusal = %v", err)
	}
	if !strings.Contains(err.Error(), "retry the original removal command") || strings.Contains(err.Error(), "sudo syswarden uninstall") {
		t.Fatalf("service refusal redirects native package removal to standalone uninstall: %v", err)
	}
	if cronCalls != 0 || wireGuardCalls != 0 || cleanupCalls != 0 {
		t.Fatalf("state cleanup ran after service preparation failure: cron=%d WireGuard=%d firewall=%d", cronCalls, wireGuardCalls, cleanupCalls)
	}
	if uninstallCalls != 0 {
		t.Fatalf("uninstall reached host mutation after cleanup refusal: %d", uninstallCalls)
	}
}

func TestUninstallRefusesBeforeServiceOrFirewallMutationWhenTombstonePublicationFails_SW2_FWBACKEND_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	previousUninstall := uninstallHostSystem
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
		uninstallHostSystem = previousUninstall
	})

	sentinel := errors.New("synthetic tombstone publication failure")
	prepareCalls := 0
	wireGuardCalls := 0
	cleanupCalls := 0
	uninstallCalls := 0
	beginRemoval = func() error { return sentinel }
	removeOwnedCronStateForRemoval = func() error { return nil }
	prepareFirewallStateForRemoval = func() error { prepareCalls++; return nil }
	removeOwnedWireGuardStateForRemoval = func() error { wireGuardCalls++; return nil }
	cleanupFirewallStateForRemoval = func(context.Context) error { cleanupCalls++; return nil }
	removePreparedServiceArtifacts = func() error { return nil }
	removePreparedFirewallRuntimeLock = func() error { return nil }
	uninstallHostSystem = func() error { uninstallCalls++; return nil }
	err := uninstallCmd.RunE(uninstallCmd, nil)
	if err == nil || !errors.Is(err, sentinel) || !strings.Contains(err.Error(), "durable removal barrier is published") {
		t.Fatalf("uninstall tombstone refusal = %v", err)
	}
	if prepareCalls != 0 || wireGuardCalls != 0 || cleanupCalls != 0 || uninstallCalls != 0 {
		t.Fatalf("tombstone refusal reached later phases: prepare=%d WireGuard=%d cleanup=%d uninstall=%d", prepareCalls, wireGuardCalls, cleanupCalls, uninstallCalls)
	}
}

func TestUninstallRefusesBeforeHostMutationWhenFirewallCleanupFails_SW2_FWBACKEND_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	previousUninstall := uninstallHostSystem
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
		uninstallHostSystem = previousUninstall
	})

	sentinel := errors.New("synthetic inactive wrapper ownership debt")
	uninstallCalls := 0
	beginRemoval = func() error { return nil }
	removeOwnedCronStateForRemoval = func() error { return nil }
	prepareFirewallStateForRemoval = func() error { return nil }
	removeOwnedWireGuardStateForRemoval = func() error { return nil }
	cleanupFirewallStateForRemoval = func(context.Context) error { return sentinel }
	removePreparedServiceArtifacts = func() error { return nil }
	removePreparedFirewallRuntimeLock = func() error { return nil }
	uninstallHostSystem = func() error {
		uninstallCalls++
		return nil
	}
	err := uninstallCmd.RunE(uninstallCmd, nil)
	if err == nil || !errors.Is(err, sentinel) || !strings.Contains(err.Error(), "before verified firewall cleanup") {
		t.Fatalf("uninstall cleanup refusal = %v", err)
	}
	if uninstallCalls != 0 {
		t.Fatalf("uninstall reached host mutation after cleanup refusal: %d", uninstallCalls)
	}
}

func TestRemovalScansProcessesBeforeCronStateRemoval_SW2_FWBACKEND_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
	})

	sentinel := errors.New("synthetic unsafe cron.d artifact")
	processScanCalls := 0
	wireGuardCalls := 0
	cleanupCalls := 0
	beginRemoval = func() error { return nil }
	removeOwnedCronStateForRemoval = func() error { return sentinel }
	prepareFirewallStateForRemoval = func() error { processScanCalls++; return nil }
	removeOwnedWireGuardStateForRemoval = func() error { wireGuardCalls++; return nil }
	cleanupFirewallStateForRemoval = func(context.Context) error { cleanupCalls++; return nil }
	removePreparedServiceArtifacts = func() error { return nil }
	removePreparedFirewallRuntimeLock = func() error { return nil }
	err := preparePackageRemovalCmd.RunE(preparePackageRemovalCmd, nil)
	if err == nil || !errors.Is(err, sentinel) || !strings.Contains(err.Error(), "before exact cron.d cleanup") {
		t.Fatalf("cron state refusal = %v", err)
	}
	if processScanCalls != 1 || wireGuardCalls != 0 || cleanupCalls != 0 {
		t.Fatalf("cron state refusal ordering: process scans=%d WireGuard=%d cleanup=%d", processScanCalls, wireGuardCalls, cleanupCalls)
	}
}

func TestUninstallRunsHostRemovalOnlyAfterVerifiedFirewallPreparation_SW2_FWBACKEND_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousIntegration := removeOwnedIntegrationArtifactsForRemoval
	previousSocket := attestRuntimeSocketsAbsentForRemoval
	previousPolicy := removeOwnedRsyslogSELinuxPolicyForRemoval
	previousCISTombstone := requireRemovalTombstoneForCISPolicyRemoval
	previousCISPolicies := removeExactCISHardeningPoliciesForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	previousUninstall := uninstallHostSystem
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removeOwnedIntegrationArtifactsForRemoval = previousIntegration
		attestRuntimeSocketsAbsentForRemoval = previousSocket
		removeOwnedRsyslogSELinuxPolicyForRemoval = previousPolicy
		requireRemovalTombstoneForCISPolicyRemoval = previousCISTombstone
		removeExactCISHardeningPoliciesForRemoval = previousCISPolicies
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
		uninstallHostSystem = previousUninstall
	})

	var order []string
	beginRemoval = func() error {
		order = append(order, "tombstone-publish")
		return nil
	}
	removeOwnedCronStateForRemoval = func() error {
		order = append(order, "cron-state-removal")
		return nil
	}
	prepareFirewallStateForRemoval = func() error {
		order = append(order, "service-stop")
		return nil
	}
	removeOwnedWireGuardStateForRemoval = func() error {
		order = append(order, "wireguard-removal")
		return nil
	}
	cleanupFirewallStateForRemoval = func(context.Context) error {
		order = append(order, "firewall-cleanup")
		return nil
	}
	removeOwnedIntegrationArtifactsForRemoval = func() (integration.RsyslogPackageRemovalOutcome, error) {
		order = append(order, "rsyslog-artifact-removal-and-restart")
		return integration.RsyslogPackageRemovalActiveQuiesced, nil
	}
	attestRuntimeSocketsAbsentForRemoval = func() error {
		order = append(order, "runtime-socket-removal")
		return nil
	}
	removeOwnedRsyslogSELinuxPolicyForRemoval = func() error {
		order = append(order, "rsyslog-selinux-policy-removal")
		return nil
	}
	requireRemovalTombstoneForCISPolicyRemoval = func() error {
		order = append(order, "tombstone-reattest")
		return nil
	}
	removeExactCISHardeningPoliciesForRemoval = func() error {
		order = append(order, "cis-hardening-policy-removal")
		return nil
	}
	removePreparedServiceArtifacts = func() error {
		order = append(order, "service-artifact-removal")
		return nil
	}
	removePreparedFirewallRuntimeLock = func() error {
		order = append(order, "runtime-lock-removal")
		return nil
	}
	uninstallHostSystem = func() error {
		order = append(order, "host-removal")
		return nil
	}
	if err := uninstallCmd.RunE(uninstallCmd, nil); err != nil {
		t.Fatalf("verified uninstall: %v", err)
	}
	if got := strings.Join(order, ","); got != "tombstone-publish,service-stop,cron-state-removal,wireguard-removal,firewall-cleanup,rsyslog-artifact-removal-and-restart,runtime-socket-removal,rsyslog-selinux-policy-removal,tombstone-reattest,cis-hardening-policy-removal,service-artifact-removal,runtime-lock-removal,host-removal" {
		t.Fatalf("uninstall order = %q", got)
	}
}

func TestPackageRemovalUsesVerifiedFirewallPreparationOnly_SW2_FWBACKEND_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousIntegration := removeOwnedIntegrationArtifactsForRemoval
	previousSocket := attestRuntimeSocketsAbsentForRemoval
	previousPolicy := removeOwnedRsyslogSELinuxPolicyForRemoval
	previousCISTombstone := requireRemovalTombstoneForCISPolicyRemoval
	previousCISPolicies := removeExactCISHardeningPoliciesForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removeOwnedIntegrationArtifactsForRemoval = previousIntegration
		attestRuntimeSocketsAbsentForRemoval = previousSocket
		removeOwnedRsyslogSELinuxPolicyForRemoval = previousPolicy
		requireRemovalTombstoneForCISPolicyRemoval = previousCISTombstone
		removeExactCISHardeningPoliciesForRemoval = previousCISPolicies
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
	})

	var order []string
	beginRemoval = func() error {
		order = append(order, "tombstone-publish")
		return nil
	}
	removeOwnedCronStateForRemoval = func() error {
		order = append(order, "cron-state-removal")
		return nil
	}
	prepareFirewallStateForRemoval = func() error {
		order = append(order, "service-stop")
		return nil
	}
	removeOwnedWireGuardStateForRemoval = func() error {
		order = append(order, "wireguard-removal")
		return nil
	}
	cleanupFirewallStateForRemoval = func(context.Context) error {
		order = append(order, "firewall-cleanup")
		return nil
	}
	removeOwnedIntegrationArtifactsForRemoval = func() (integration.RsyslogPackageRemovalOutcome, error) {
		order = append(order, "rsyslog-artifact-removal-and-restart")
		return integration.RsyslogPackageRemovalActiveQuiesced, nil
	}
	attestRuntimeSocketsAbsentForRemoval = func() error {
		order = append(order, "runtime-socket-removal")
		return nil
	}
	removeOwnedRsyslogSELinuxPolicyForRemoval = func() error {
		order = append(order, "rsyslog-selinux-policy-removal")
		return nil
	}
	requireRemovalTombstoneForCISPolicyRemoval = func() error {
		order = append(order, "tombstone-reattest")
		return nil
	}
	removeExactCISHardeningPoliciesForRemoval = func() error {
		order = append(order, "cis-hardening-policy-removal")
		return nil
	}
	removePreparedServiceArtifacts = func() error {
		order = append(order, "service-artifact-removal")
		return nil
	}
	removePreparedFirewallRuntimeLock = func() error {
		order = append(order, "runtime-lock-removal")
		return nil
	}
	if err := preparePackageRemovalCmd.RunE(preparePackageRemovalCmd, nil); err != nil {
		t.Fatalf("prepare-package-removal: %v", err)
	}
	if got := strings.Join(order, ","); got != "tombstone-publish,service-stop,cron-state-removal,wireguard-removal,firewall-cleanup,rsyslog-artifact-removal-and-restart,runtime-socket-removal,rsyslog-selinux-policy-removal,tombstone-reattest,cis-hardening-policy-removal,service-artifact-removal,runtime-lock-removal" {
		t.Fatalf("package removal preparation order = %q", got)
	}
}

func TestPackageRemovalBranchesOnTypedRsyslogOutcome_SW2_PKG_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousIntegration := removeOwnedIntegrationArtifactsForRemoval
	previousSocket := attestRuntimeSocketsAbsentForRemoval
	previousPolicy := removeOwnedRsyslogSELinuxPolicyForRemoval
	previousCISTombstone := requireRemovalTombstoneForCISPolicyRemoval
	previousCISPolicies := removeExactCISHardeningPoliciesForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removeOwnedIntegrationArtifactsForRemoval = previousIntegration
		attestRuntimeSocketsAbsentForRemoval = previousSocket
		removeOwnedRsyslogSELinuxPolicyForRemoval = previousPolicy
		requireRemovalTombstoneForCISPolicyRemoval = previousCISTombstone
		removeExactCISHardeningPoliciesForRemoval = previousCISPolicies
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
	})

	configureEarlierPhases := func() {
		beginRemoval = func() error { return nil }
		prepareFirewallStateForRemoval = func() error { return nil }
		removeOwnedCronStateForRemoval = func() error { return nil }
		removeOwnedWireGuardStateForRemoval = func() error { return nil }
		cleanupFirewallStateForRemoval = func(context.Context) error { return nil }
	}

	t.Run("offline complete skips socket and policy mutators", func(t *testing.T) {
		configureEarlierPhases()
		var order []string
		removeOwnedIntegrationArtifactsForRemoval = func() (integration.RsyslogPackageRemovalOutcome, error) {
			order = append(order, "offline-attestation")
			return integration.RsyslogPackageRemovalOfflineAlreadyComplete, nil
		}
		attestRuntimeSocketsAbsentForRemoval = func() error {
			order = append(order, "forbidden-socket-mutation")
			return nil
		}
		removeOwnedRsyslogSELinuxPolicyForRemoval = func() error {
			order = append(order, "forbidden-policy-mutation")
			return nil
		}
		requireRemovalTombstoneForCISPolicyRemoval = func() error {
			order = append(order, "tombstone-reattest")
			return nil
		}
		removeExactCISHardeningPoliciesForRemoval = func() error {
			order = append(order, "cis-hardening-policy-removal")
			return nil
		}
		removePreparedServiceArtifacts = func() error {
			order = append(order, "service-artifact-removal")
			return nil
		}
		removePreparedFirewallRuntimeLock = func() error {
			order = append(order, "runtime-lock-removal")
			return nil
		}

		if err := prepareVerifiedFirewallRemoval(t.Context(), false); err != nil {
			t.Fatalf("offline-complete removal preparation: %v", err)
		}
		if got := strings.Join(order, ","); got != "offline-attestation,tombstone-reattest,cis-hardening-policy-removal,service-artifact-removal,runtime-lock-removal" {
			t.Fatalf("offline-complete order = %q", got)
		}
	})

	t.Run("optional absent skips socket and policy mutators", func(t *testing.T) {
		configureEarlierPhases()
		var order []string
		removeOwnedIntegrationArtifactsForRemoval = func() (integration.RsyslogPackageRemovalOutcome, error) {
			order = append(order, "optional-absence")
			return integration.RsyslogPackageRemovalOptionalAbsent, nil
		}
		attestRuntimeSocketsAbsentForRemoval = func() error {
			order = append(order, "forbidden-socket-mutation")
			return nil
		}
		removeOwnedRsyslogSELinuxPolicyForRemoval = func() error {
			order = append(order, "forbidden-policy-mutation")
			return nil
		}
		requireRemovalTombstoneForCISPolicyRemoval = func() error {
			order = append(order, "tombstone-reattest")
			return nil
		}
		removeExactCISHardeningPoliciesForRemoval = func() error {
			order = append(order, "cis-hardening-policy-removal")
			return nil
		}
		removePreparedServiceArtifacts = func() error {
			order = append(order, "service-artifact-removal")
			return nil
		}
		removePreparedFirewallRuntimeLock = func() error {
			order = append(order, "runtime-lock-removal")
			return nil
		}

		if err := prepareVerifiedFirewallRemoval(t.Context(), false); err != nil {
			t.Fatalf("optional-absent removal preparation: %v", err)
		}
		if got := strings.Join(order, ","); got != "optional-absence,tombstone-reattest,cis-hardening-policy-removal,service-artifact-removal,runtime-lock-removal" {
			t.Fatalf("optional-absent order = %q", got)
		}
	})

	t.Run("unknown outcome fails closed", func(t *testing.T) {
		configureEarlierPhases()
		laterCalls := 0
		removeOwnedIntegrationArtifactsForRemoval = func() (integration.RsyslogPackageRemovalOutcome, error) {
			return integration.RsyslogPackageRemovalOutcomeUnknown, nil
		}
		attestRuntimeSocketsAbsentForRemoval = func() error { laterCalls++; return nil }
		removeOwnedRsyslogSELinuxPolicyForRemoval = func() error { laterCalls++; return nil }
		requireRemovalTombstoneForCISPolicyRemoval = func() error { laterCalls++; return nil }
		removeExactCISHardeningPoliciesForRemoval = func() error { laterCalls++; return nil }
		removePreparedServiceArtifacts = func() error { laterCalls++; return nil }
		removePreparedFirewallRuntimeLock = func() error { laterCalls++; return nil }

		err := prepareVerifiedFirewallRemoval(t.Context(), false)
		if err == nil || !strings.Contains(err.Error(), "unrecognized rsyslog package-removal outcome") ||
			!strings.Contains(err.Error(), "durable removal barrier is retained") {
			t.Fatalf("unknown rsyslog outcome refusal = %v", err)
		}
		if laterCalls != 0 {
			t.Fatalf("unknown rsyslog outcome reached %d later mutators", laterCalls)
		}
	})
}

func TestPackageRemovalRetainsBarrierWhenIntegrationCleanupFails_SW2_PKG_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousIntegration := removeOwnedIntegrationArtifactsForRemoval
	previousSocket := attestRuntimeSocketsAbsentForRemoval
	previousPolicy := removeOwnedRsyslogSELinuxPolicyForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removeOwnedIntegrationArtifactsForRemoval = previousIntegration
		attestRuntimeSocketsAbsentForRemoval = previousSocket
		removeOwnedRsyslogSELinuxPolicyForRemoval = previousPolicy
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
	})

	sentinel := errors.New("synthetic rsyslog recovery failure")
	serviceArtifactCalls := 0
	beginRemoval = func() error { return nil }
	prepareFirewallStateForRemoval = func() error { return nil }
	removeOwnedCronStateForRemoval = func() error { return nil }
	removeOwnedWireGuardStateForRemoval = func() error { return nil }
	cleanupFirewallStateForRemoval = func(context.Context) error { return nil }
	removeOwnedIntegrationArtifactsForRemoval = func() (integration.RsyslogPackageRemovalOutcome, error) {
		return integration.RsyslogPackageRemovalOutcomeUnknown, sentinel
	}
	removePreparedServiceArtifacts = func() error {
		serviceArtifactCalls++
		return nil
	}
	removePreparedFirewallRuntimeLock = func() error { return nil }
	err := preparePackageRemovalCmd.RunE(preparePackageRemovalCmd, nil)
	if err == nil || !errors.Is(err, sentinel) ||
		!strings.Contains(err.Error(), "durable removal barrier is retained") {
		t.Fatalf("integration cleanup refusal = %v", err)
	}
	if serviceArtifactCalls != 0 {
		t.Fatalf("service artifacts removed after integration failure: %d", serviceArtifactCalls)
	}
}

func TestPackageRemovalKeepsSELinuxPolicyUntilProducerAndSocketTeardownSucceed_SW2_PKG_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousIntegration := removeOwnedIntegrationArtifactsForRemoval
	previousSocket := attestRuntimeSocketsAbsentForRemoval
	previousPolicy := removeOwnedRsyslogSELinuxPolicyForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removeOwnedIntegrationArtifactsForRemoval = previousIntegration
		attestRuntimeSocketsAbsentForRemoval = previousSocket
		removeOwnedRsyslogSELinuxPolicyForRemoval = previousPolicy
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
	})

	for _, test := range []struct {
		name      string
		failPhase string
		wantOrder string
		wantText  string
	}{
		{
			name:      "runtime socket failure preserves policy",
			failPhase: "socket",
			wantOrder: "rsyslog-restart,socket",
			wantText:  "SELinux policy and durable removal barrier are retained",
		},
		{
			name:      "policy failure stops later cleanup",
			failPhase: "policy",
			wantOrder: "rsyslog-restart,socket,policy",
			wantText:  "runtime socket is absent, and the durable removal barrier is retained",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			sentinel := errors.New("synthetic " + test.failPhase + " teardown failure")
			var order []string
			beginRemoval = func() error { return nil }
			prepareFirewallStateForRemoval = func() error { return nil }
			removeOwnedCronStateForRemoval = func() error { return nil }
			removeOwnedWireGuardStateForRemoval = func() error { return nil }
			cleanupFirewallStateForRemoval = func(context.Context) error { return nil }
			removeOwnedIntegrationArtifactsForRemoval = func() (integration.RsyslogPackageRemovalOutcome, error) {
				order = append(order, "rsyslog-restart")
				return integration.RsyslogPackageRemovalActiveQuiesced, nil
			}
			attestRuntimeSocketsAbsentForRemoval = func() error {
				order = append(order, "socket")
				if test.failPhase == "socket" {
					return sentinel
				}
				return nil
			}
			removeOwnedRsyslogSELinuxPolicyForRemoval = func() error {
				order = append(order, "policy")
				if test.failPhase == "policy" {
					return sentinel
				}
				return nil
			}
			removePreparedServiceArtifacts = func() error {
				order = append(order, "service-artifacts")
				return nil
			}
			removePreparedFirewallRuntimeLock = func() error {
				order = append(order, "runtime-lock")
				return nil
			}

			err := prepareVerifiedFirewallRemoval(t.Context(), false)
			if err == nil || !errors.Is(err, sentinel) || !strings.Contains(err.Error(), test.wantText) {
				t.Fatalf("%s refusal = %v", test.failPhase, err)
			}
			if got := strings.Join(order, ","); got != test.wantOrder {
				t.Fatalf("%s failure order = %q, want %q", test.failPhase, got, test.wantOrder)
			}
		})
	}
}

func TestPackageRemovalRefusesCISCleanupWhenTombstoneReattestationFails_SW2_PKG_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousIntegration := removeOwnedIntegrationArtifactsForRemoval
	previousSocket := attestRuntimeSocketsAbsentForRemoval
	previousPolicy := removeOwnedRsyslogSELinuxPolicyForRemoval
	previousCISTombstone := requireRemovalTombstoneForCISPolicyRemoval
	previousCISPolicies := removeExactCISHardeningPoliciesForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removeOwnedIntegrationArtifactsForRemoval = previousIntegration
		attestRuntimeSocketsAbsentForRemoval = previousSocket
		removeOwnedRsyslogSELinuxPolicyForRemoval = previousPolicy
		requireRemovalTombstoneForCISPolicyRemoval = previousCISTombstone
		removeExactCISHardeningPoliciesForRemoval = previousCISPolicies
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
	})

	sentinel := errors.New("synthetic removal tombstone loss")
	var order []string
	beginRemoval = func() error { return nil }
	prepareFirewallStateForRemoval = func() error { return nil }
	removeOwnedCronStateForRemoval = func() error { return nil }
	removeOwnedWireGuardStateForRemoval = func() error { return nil }
	cleanupFirewallStateForRemoval = func(context.Context) error { return nil }
	removeOwnedIntegrationArtifactsForRemoval = func() (integration.RsyslogPackageRemovalOutcome, error) {
		order = append(order, "rsyslog-restart")
		return integration.RsyslogPackageRemovalActiveQuiesced, nil
	}
	attestRuntimeSocketsAbsentForRemoval = func() error {
		order = append(order, "runtime-socket")
		return nil
	}
	removeOwnedRsyslogSELinuxPolicyForRemoval = func() error {
		order = append(order, "rsyslog-selinux-policy")
		return nil
	}
	requireRemovalTombstoneForCISPolicyRemoval = func() error {
		order = append(order, "tombstone-reattest")
		return sentinel
	}
	removeExactCISHardeningPoliciesForRemoval = func() error {
		order = append(order, "forbidden-cis-hardening-policy")
		return nil
	}
	removePreparedServiceArtifacts = func() error {
		order = append(order, "forbidden-service-artifacts")
		return nil
	}
	removePreparedFirewallRuntimeLock = func() error {
		order = append(order, "forbidden-runtime-lock")
		return nil
	}

	err := prepareVerifiedFirewallRemoval(t.Context(), false)
	if err == nil || !errors.Is(err, sentinel) ||
		!strings.Contains(err.Error(), "durable removal barrier could not be reattested") ||
		!strings.Contains(err.Error(), "CIS policies, prepared service artifacts, and runtime lock are retained") {
		t.Fatalf("CIS tombstone reattestation refusal = %v", err)
	}
	if got := strings.Join(order, ","); got != "rsyslog-restart,runtime-socket,rsyslog-selinux-policy,tombstone-reattest" {
		t.Fatalf("CIS tombstone reattestation failure order = %q", got)
	}
}

func TestPackageRemovalRetainsBarrierWhenCISHardeningPolicyCleanupFails_SW2_PKG_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousIntegration := removeOwnedIntegrationArtifactsForRemoval
	previousSocket := attestRuntimeSocketsAbsentForRemoval
	previousPolicy := removeOwnedRsyslogSELinuxPolicyForRemoval
	previousCISTombstone := requireRemovalTombstoneForCISPolicyRemoval
	previousCISPolicies := removeExactCISHardeningPoliciesForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removeOwnedIntegrationArtifactsForRemoval = previousIntegration
		attestRuntimeSocketsAbsentForRemoval = previousSocket
		removeOwnedRsyslogSELinuxPolicyForRemoval = previousPolicy
		requireRemovalTombstoneForCISPolicyRemoval = previousCISTombstone
		removeExactCISHardeningPoliciesForRemoval = previousCISPolicies
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
	})

	sentinel := errors.New("synthetic CIS hardening policy cleanup failure")
	var order []string
	beginRemoval = func() error { return nil }
	prepareFirewallStateForRemoval = func() error { return nil }
	removeOwnedCronStateForRemoval = func() error { return nil }
	removeOwnedWireGuardStateForRemoval = func() error { return nil }
	cleanupFirewallStateForRemoval = func(context.Context) error { return nil }
	removeOwnedIntegrationArtifactsForRemoval = func() (integration.RsyslogPackageRemovalOutcome, error) {
		order = append(order, "rsyslog-restart")
		return integration.RsyslogPackageRemovalActiveQuiesced, nil
	}
	attestRuntimeSocketsAbsentForRemoval = func() error {
		order = append(order, "runtime-socket")
		return nil
	}
	removeOwnedRsyslogSELinuxPolicyForRemoval = func() error {
		order = append(order, "rsyslog-selinux-policy")
		return nil
	}
	requireRemovalTombstoneForCISPolicyRemoval = func() error {
		order = append(order, "tombstone-reattest")
		return nil
	}
	removeExactCISHardeningPoliciesForRemoval = func() error {
		order = append(order, "cis-hardening-policy")
		return sentinel
	}
	removePreparedServiceArtifacts = func() error {
		order = append(order, "forbidden-service-artifacts")
		return nil
	}
	removePreparedFirewallRuntimeLock = func() error {
		order = append(order, "forbidden-runtime-lock")
		return nil
	}

	err := prepareVerifiedFirewallRemoval(t.Context(), false)
	if err == nil || !errors.Is(err, sentinel) ||
		!strings.Contains(err.Error(), "before exact CIS hardening policy cleanup") ||
		!strings.Contains(err.Error(), "durable removal barrier") ||
		!strings.Contains(err.Error(), "retained for retry") {
		t.Fatalf("CIS hardening policy cleanup refusal = %v", err)
	}
	if got := strings.Join(order, ","); got != "rsyslog-restart,runtime-socket,rsyslog-selinux-policy,tombstone-reattest,cis-hardening-policy" {
		t.Fatalf("CIS hardening policy cleanup failure order = %q", got)
	}
}

func TestPackageRemovalRetainsBarrierWhenRuntimeLockCleanupFails_SW2_PKG_001(t *testing.T) {
	previousBegin := beginRemoval
	previousCron := removeOwnedCronStateForRemoval
	previousPrepare := prepareFirewallStateForRemoval
	previousWireGuard := removeOwnedWireGuardStateForRemoval
	previousCleanup := cleanupFirewallStateForRemoval
	previousIntegration := removeOwnedIntegrationArtifactsForRemoval
	previousSocket := attestRuntimeSocketsAbsentForRemoval
	previousPolicy := removeOwnedRsyslogSELinuxPolicyForRemoval
	previousCISTombstone := requireRemovalTombstoneForCISPolicyRemoval
	previousCISPolicies := removeExactCISHardeningPoliciesForRemoval
	previousRemoveServices := removePreparedServiceArtifacts
	previousRemoveRuntimeLock := removePreparedFirewallRuntimeLock
	t.Cleanup(func() {
		beginRemoval = previousBegin
		removeOwnedCronStateForRemoval = previousCron
		prepareFirewallStateForRemoval = previousPrepare
		removeOwnedWireGuardStateForRemoval = previousWireGuard
		cleanupFirewallStateForRemoval = previousCleanup
		removeOwnedIntegrationArtifactsForRemoval = previousIntegration
		attestRuntimeSocketsAbsentForRemoval = previousSocket
		removeOwnedRsyslogSELinuxPolicyForRemoval = previousPolicy
		requireRemovalTombstoneForCISPolicyRemoval = previousCISTombstone
		removeExactCISHardeningPoliciesForRemoval = previousCISPolicies
		removePreparedServiceArtifacts = previousRemoveServices
		removePreparedFirewallRuntimeLock = previousRemoveRuntimeLock
	})

	sentinel := errors.New("synthetic busy runtime lock")
	beginRemoval = func() error { return nil }
	prepareFirewallStateForRemoval = func() error { return nil }
	removeOwnedCronStateForRemoval = func() error { return nil }
	removeOwnedWireGuardStateForRemoval = func() error { return nil }
	cleanupFirewallStateForRemoval = func(context.Context) error { return nil }
	removeOwnedIntegrationArtifactsForRemoval = func() (integration.RsyslogPackageRemovalOutcome, error) {
		return integration.RsyslogPackageRemovalActiveQuiesced, nil
	}
	attestRuntimeSocketsAbsentForRemoval = func() error { return nil }
	removeOwnedRsyslogSELinuxPolicyForRemoval = func() error { return nil }
	requireRemovalTombstoneForCISPolicyRemoval = func() error { return nil }
	removeExactCISHardeningPoliciesForRemoval = func() error { return nil }
	removePreparedServiceArtifacts = func() error { return nil }
	removePreparedFirewallRuntimeLock = func() error { return sentinel }
	err := preparePackageRemovalCmd.RunE(preparePackageRemovalCmd, nil)
	if err == nil || !errors.Is(err, sentinel) ||
		!strings.Contains(err.Error(), "exact runtime lock could not be removed") ||
		!strings.Contains(err.Error(), "durable removal barrier is retained") {
		t.Fatalf("runtime lock cleanup refusal = %v", err)
	}
}

func TestPackageRemovalCommandRemainsInternalAndArgumentFree_SW2_FWBACKEND_001(t *testing.T) {
	if !preparePackageRemovalCmd.Hidden {
		t.Fatal("prepare-package-removal must remain hidden from the operator command surface")
	}
	if preparePackageRemovalCmd.Name() != "prepare-package-removal" {
		t.Fatalf("internal removal command name = %q", preparePackageRemovalCmd.Name())
	}
	if err := preparePackageRemovalCmd.Args(preparePackageRemovalCmd, nil); err != nil {
		t.Fatalf("zero-argument package removal contract: %v", err)
	}
	if err := preparePackageRemovalCmd.Args(preparePackageRemovalCmd, []string{"unexpected"}); err == nil {
		t.Fatal("internal package removal command accepted an argument")
	}
}

func TestUninstallPackageAuthorityRefusesBeforeAnyProductMutation(t *testing.T) {
	// This test selects a healthy installation owned by a package manager.
	// Independent debt and policy gates have their own refusal tests.
	apkDebt, updateDebt := verifyAPKRemovalDebtHook, verifyNativeUpdateDebtHook
	launchers, transition := preflightAPKLaunchersForRemoval, preflightWireGuardPolicyTransition
	t.Cleanup(func() {
		verifyAPKRemovalDebtHook, verifyNativeUpdateDebtHook = apkDebt, updateDebt
		preflightAPKLaunchersForRemoval, preflightWireGuardPolicyTransition = launchers, transition
	})
	verifyAPKRemovalDebtHook = func(context.Context) error { return nil }
	verifyNativeUpdateDebtHook = func(context.Context) error { return nil }
	preflightAPKLaunchersForRemoval = func() error { return nil }
	preflightWireGuardPolicyTransition = func() error { return nil }
	previousAuthority := preflightUninstall
	previousBegin := beginRemoval
	previousRecovery := recoverPendingFirewallTransactionHook
	previousConfig := initConfigHook
	t.Cleanup(func() {
		preflightUninstall = previousAuthority
		beginRemoval = previousBegin
		recoverPendingFirewallTransactionHook = previousRecovery
		initConfigHook = previousConfig
	})
	t.Setenv("SYSWARDEN_PKG_INSTALL", "1")
	sentinel := errors.New("native package manager owns the installation")
	preflightUninstall = func() error { return sentinel }
	beginRemoval = func() error { t.Fatal("removal barrier created after package refusal"); return nil }
	recoverPendingFirewallTransactionHook = func() error { t.Fatal("firewall recovery ran after package refusal"); return nil }
	initConfigHook = func() { t.Fatal("configuration loaded after package refusal") }
	if err := rootCmd.PersistentPreRunE(uninstallCmd, nil); !errors.Is(err, sentinel) {
		t.Fatalf("pre-run refusal: %v", err)
	}
	if err := uninstallCmd.RunE(uninstallCmd, nil); !errors.Is(err, sentinel) {
		t.Fatalf("run refusal: %v", err)
	}
}

func TestStandaloneFinalizationCobraLifecycle(t *testing.T) {
	apkDebt, updateDebt := verifyAPKRemovalDebtHook, verifyNativeUpdateDebtHook
	launchers, transition := preflightAPKLaunchersForRemoval, preflightWireGuardPolicyTransition
	edit, authority := refusePendingModuleEditHook, preflightUninstall
	inspect, resume := standaloneFinalizationPending, resumeStandaloneFinalization
	recoverFirewall, inspectFirewall := recoverPendingFirewallTransactionHook, refusePendingFirewallTransactionHook
	loadConfig, begin := initConfigHook, beginRemoval
	t.Cleanup(func() {
		verifyAPKRemovalDebtHook, verifyNativeUpdateDebtHook = apkDebt, updateDebt
		preflightAPKLaunchersForRemoval, preflightWireGuardPolicyTransition = launchers, transition
		refusePendingModuleEditHook, preflightUninstall = edit, authority
		standaloneFinalizationPending, resumeStandaloneFinalization = inspect, resume
		recoverPendingFirewallTransactionHook, refusePendingFirewallTransactionHook = recoverFirewall, inspectFirewall
		initConfigHook, beginRemoval = loadConfig, begin
	})
	verifyAPKRemovalDebtHook = func(context.Context) error { return nil }
	verifyNativeUpdateDebtHook = func(context.Context) error { return nil }
	preflightAPKLaunchersForRemoval = func() error { return nil }
	preflightWireGuardPolicyTransition = func() error { return nil }
	refusePendingModuleEditHook = func() error { return nil }
	preflightUninstall = func() error { return nil }
	recoveryErr := errors.New("pending firewall transaction requires recovery")
	terminalErr := errors.New("original standalone receipt was refused")
	for _, tc := range []struct {
		name                                                 string
		marker, pending, changed                             bool
		resumeErr                                            error
		wantError                                            string
		wantInspection, wantRecovery, wantResume, wantConfig bool
	}{
		{name: "terminal", marker: true, wantInspection: true, wantResume: true},
		{name: "terminal refused", marker: true, resumeErr: terminalErr, wantError: terminalErr.Error(), wantInspection: true, wantResume: true},
		{name: "terminal pending firewall transaction", marker: true, pending: true, wantError: recoveryErr.Error(), wantInspection: true},
		{name: "terminal disappeared", marker: true, changed: true, wantError: "marker disappeared", wantInspection: true},
		{name: "ordinary pending firewall transaction", pending: true, wantError: recoveryErr.Error(), wantRecovery: true},
		{name: "terminal appeared after ordinary preparation", changed: true, wantError: "marker appeared", wantRecovery: true, wantConfig: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lock := filepath.Join(t.TempDir(), "syswarden-firewall.lock")
			inspected, resumed, loaded := false, false, false
			reads := 0
			standaloneFinalizationPending = func() (bool, error) {
				reads++
				if tc.changed && reads == 2 {
					return !tc.marker, nil
				}
				return tc.marker, nil
			}
			refusePendingFirewallTransactionHook = func() error {
				inspected = true
				if tc.pending {
					return recoveryErr
				}
				return nil
			}
			recoverPendingFirewallTransactionHook = func() error {
				if err := os.WriteFile(lock, nil, 0600); err != nil {
					t.Fatal(err)
				}
				if tc.pending {
					return recoveryErr
				}
				return nil
			}
			initConfigHook = func() { loaded = true }
			resumeStandaloneFinalization = func(context.Context, func() (config.LegacyCompletionDecision, error)) (bool, error) {
				if tc.changed {
					return false, nil
				}
				resumed = true
				return true, tc.resumeErr
			}
			beginRemoval = func() error { t.Fatal("started a new removal"); return nil }
			root := &cobra.Command{Use: "syswarden", PersistentPreRunE: rootCmd.PersistentPreRunE, SilenceUsage: true, SilenceErrors: true}
			root.AddCommand(&cobra.Command{Use: "uninstall", RunE: uninstallCmd.RunE})
			root.SetArgs([]string{"uninstall"})
			err := root.ExecuteContext(t.Context())
			if (err == nil) != (tc.wantError == "") || err != nil && !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("uninstall returned %v, want %q", err, tc.wantError)
			}
			_, lockErr := os.Lstat(lock)
			if tc.wantRecovery && lockErr != nil || !tc.wantRecovery && !errors.Is(lockErr, os.ErrNotExist) {
				t.Fatalf("firewall lock inspection returned %v, want recovery %t", lockErr, tc.wantRecovery)
			}
			if inspected != tc.wantInspection || resumed != tc.wantResume || loaded != tc.wantConfig {
				t.Fatalf("firewall inspection=%t, terminal resume=%t, configuration load=%t", inspected, resumed, loaded)
			}
		})
	}
}
