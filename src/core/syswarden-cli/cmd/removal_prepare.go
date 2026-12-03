package cmd

import (
	"context"
	"errors"
	"fmt"
	"syswarden-cli/config"
	"syswarden-cli/pkg/firewall"
	"syswarden-cli/pkg/integration"
	"syswarden-cli/pkg/network"
	"syswarden-cli/pkg/security"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

var preflightSSHPolicyForRemoval = system.PreflightSSHPolicyRemoval
var retireSSHPolicyEvidenceForRemoval = system.RetireSSHPolicyEvidenceForRemoval

var checkAppliedCompletionForRemoval = integration.CheckAppliedCompletionPreservation

var preflightPackageWireGuardRemoval = network.PreflightWireGuardRemoval

var beginRemoval = func() error {
	if err := preflightPackageWireGuardRemoval(); err != nil {
		return err
	}
	return system.BeginRemoval()
}
var removeOwnedCronStateForRemoval = system.RemoveOwnedCronStateForRemoval
var prepareFirewallStateForRemoval = system.PrepareFirewallStateForRemoval
var preflightHistoricalHostForRemoval = system.PreflightHistoricalHostRemoval
var attestHistoricalHostRemovalComplete = system.AttestHistoricalHostRemovalComplete
var preflightHistoricalFail2banForRemoval = firewall.PreflightHistoricalFail2banRemoval
var preflightAdministratorPolicyForRemoval = firewall.PreflightAdministratorPolicyRemoval
var preflightKnownNFTPersistenceForRemoval = firewall.PreflightKnownNFTPersistenceRemoval
var cleanupFirewallStateForRemoval = firewall.CleanupOwnedCompatibilityRulesForUninstallContext
var removeOwnedWireGuardStateForRemoval = func() error {
	return system.RemoveOwnedWireGuardArtifactsForRemoval(
		network.RecoverPendingWireGuardForwardingState,
		network.CleanupOwnedWireGuardNFTState,
		network.CleanupAttestedStaleOrLegacyWireGuardNFTStateForRemoval,
		network.CleanupAttestedOrphanedWireGuardNFTStateForRemoval,
	)
}
var removePreparedServiceArtifacts = system.RemovePreparedServiceArtifactsForRemoval
var removePreparedFirewallRuntimeLock = system.RemovePreparedFirewallRuntimeLockForRemoval
var removeOwnedIntegrationArtifactsForRemoval = integration.RemoveOwnedRsyslogArtifactsForPackageRemoval
var attestRuntimeSocketsAbsentForRemoval = system.AttestRuntimeSocketAbsentForPackageRemoval
var removeOwnedRsyslogSELinuxPolicyForRemoval = integration.RemoveOwnedRsyslogSELinuxPolicyForPackageRemoval
var requireRemovalTombstoneForCISPolicyRemoval = system.RequireRemovalTombstone
var removeExactJournaldFragmentForRemoval = integration.RemoveExactJournaldFragmentForRemoval
var removeExactCISHardeningPoliciesForRemoval = security.RemoveExactCISHardeningPoliciesForRemoval
var attestRuntimeRetirementBeforeNativeErase = system.AttestRuntimeRetirementBeforeNativeErase
var removePristineDefaultConfigurationForRemoval = system.RemovePristineDefaultConfigurationForRemoval
var retireRuntimeHistoryForRemoval = firewall.RetireRuntimeHistoryForRemoval
var retireCreatedProductLogsForRemoval = system.RetireCreatedProductLogsForRemoval
var retireGeneratedListsForRemoval = system.RetireGeneratedListsForRemoval
var retireCreatedUISnapshotsForRemoval = system.RetireCreatedUISnapshotsForRemoval
var removeEmptyFirewallWrapperStateForRemoval = system.RemoveEmptyFirewallWrapperStateForRemoval
var retireActivationStateForRemoval = retireApprovedActivationStateForRemoval
var preflightAPKLaunchersForRemoval = system.PreflightAPKLauncherRemoval
var retireAPKLaunchersForRemoval = system.RetireAPKLaunchersForRemoval

// Retire only the verified product approval inventory. This short custody is
// acquired after the removal barrier and released before configuration or
// executable retirement; ambiguous state remains available for recovery.
func retireApprovedActivationStateForRemoval() (result error) {
	removal, err := config.InspectActivationStateForRemoval()
	if err != nil || removal == nil {
		return err
	}
	defer func() { result = errors.Join(result, removal.Close()) }()
	if err := removal.Revalidate(); err != nil {
		return err
	}
	return removal.Retire()
}

func removalCommandContext(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}

func standaloneCompletionForRemoval(ctx context.Context) (bool, error) {
	archived, err := system.StandaloneRemovalCompletion(ctx, false, integration.ObserveStandaloneCompletion)
	if err != nil || archived != nil {
		return archived != nil, err
	}
	return checkAppliedCompletionForRemoval()
}

func prepareVerifiedFirewallRemoval(ctx context.Context, retained bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := preflightFirewallRemoval(); err != nil {
		return err
	}
	if !retained {
		return finishVerifiedFirewallRemoval(ctx, attestHistoricalHostRemovalComplete)
	}
	if err := quiesceFirewallRemoval(func() error {
		// An existing receipt already has its original durable barrier.
		// Another process may have advanced it to finalization since preflight.
		original, err := system.StandaloneRemovalCompletion(ctx, false, integration.ObserveStandaloneCompletion)
		if err != nil {
			return err
		}
		if original == nil {
			if err := beginRemoval(); err != nil {
				return err
			}
		} else {
			if err := preflightPackageWireGuardRemoval(); err != nil {
				return err
			}
			if err := system.RecheckStandaloneRemovalReadiness(ctx); err != nil {
				return err
			}
		}
		decision, err := system.StandaloneRemovalCompletion(ctx, true, integration.ObserveStandaloneCompletion)
		if err != nil || decision == nil {
			return errors.Join(errors.New("cannot preserve the applied standalone completion on this removal barrier"), err)
		}
		return nil
	}); err != nil {
		return err
	}
	return retireVerifiedFirewallState(ctx, func() error {
		return system.VerifyStandaloneHistoricalCompletion(ctx, true, integration.ObserveStandaloneCompletion)
	})
}

func finishVerifiedFirewallRemoval(ctx context.Context, verifyHistorical func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := quiesceFirewallRemoval(beginRemoval); err != nil {
		return err
	}
	return retireVerifiedFirewallState(ctx, verifyHistorical)
}

func preflightFirewallRemoval() error {
	if err := preflightSSHPolicyForRemoval(); err != nil {
		return fmt.Errorf("SSH restoration must complete before removal starts; this read-only inspection has not published a removal barrier or stopped services; preserve the policy journal and complete separately approved restoration: %w", err)
	}
	if err := preflightAPKLaunchersForRemoval(); err != nil {
		return fmt.Errorf("APK launcher ownership requires recovery before removal starts; preserve aliases, their targets and native ownership evidence: %w", err)
	}
	if err := preflightWireGuardPolicyTransition(); err != nil {
		return fmt.Errorf("WireGuard policy transition requires recovery before lifecycle mutation: %w", err)
	}
	if err := preflightKnownNFTPersistenceForRemoval(); err != nil {
		return fmt.Errorf("persistent firewall recovery is required before removal starts; this read-only preflight has not stopped services or published a new removal barrier: %w", err)
	}
	if err := preflightHistoricalHostForRemoval(); err != nil {
		return fmt.Errorf("historical host recovery is required before removal starts; this read-only preflight has not stopped services or published a new removal barrier: %w", err)
	}
	if err := preflightHistoricalFail2banForRemoval(); err != nil {
		return fmt.Errorf("historical Fail2ban recovery is required before removal starts; this read-only preflight has not published a new removal barrier; preserve any existing evidence: %w", err)
	}
	if err := preflightAdministratorPolicyForRemoval(); err != nil {
		return fmt.Errorf("administrator policy preservation is required before removal starts; this read-only preflight has not stopped services or published a new removal barrier: %w", err)
	}
	return nil
}

func quiesceFirewallRemoval(begin func() error) error {
	if err := begin(); err != nil {
		return fmt.Errorf("refusing removal before the durable removal barrier is published: %w", err)
	}
	if err := preflightHistoricalFail2banForRemoval(); err != nil {
		return fmt.Errorf("refusing removal before historical Fail2ban recovery; this attempt has not stopped managed services or removed product files, and the durable removal barrier is retained: %w", err)
	}
	if err := preflightHistoricalHostForRemoval(); err != nil {
		return fmt.Errorf("historical host evidence changed before service preparation; the durable removal barrier and product files are retained: %w", err)
	}
	if err := preflightAdministratorPolicyForRemoval(); err != nil {
		return fmt.Errorf("administrator policy changed before service preparation; managed services have not been stopped and the durable removal barrier is retained: %w", err)
	}
	if err := preflightKnownNFTPersistenceForRemoval(); err != nil {
		return fmt.Errorf("persistent firewall evidence changed before service preparation; managed services have not been stopped and the durable removal barrier is retained: %w", err)
	}
	if err := retireSSHPolicyEvidenceForRemoval(); err != nil {
		return fmt.Errorf("verified SSH evidence relocation remains incomplete; the removal barrier and all ambiguous files are retained, and managed firewall services have not been stopped; retry the original removal command after recovery: %w", err)
	}
	if err := prepareFirewallStateForRemoval(); err != nil {
		return fmt.Errorf(
			"refusing removal before managed firewall services are stopped; the durable removal barrier is retained; resolve the reported service or runtime cause without deleting ownership evidence, then retry the original removal command: %w",
			err,
		)
	}
	return nil
}

func retireVerifiedFirewallState(ctx context.Context, verifyHistorical func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := removeOwnedCronStateForRemoval(); err != nil {
		return fmt.Errorf(
			"refusing removal before exact cron.d cleanup; the durable removal barrier, prepared exact services, and root crontab bytes are retained: %w",
			err,
		)
	}
	if err := removeOwnedWireGuardStateForRemoval(); err != nil {
		return fmt.Errorf(
			"refusing removal before exact WireGuard cleanup; the durable removal tombstone is retained; inspect exact historical state with 'sudo syswarden recover-wireguard' before explicit recovery, then retry the original removal command: %w",
			err,
		)
	}
	if err := preflightHistoricalFail2banForRemoval(); err != nil {
		return fmt.Errorf("refusing removal because historical Fail2ban evidence changed before firewall cleanup; the durable removal barrier and product files are retained: %w", err)
	}
	if err := cleanupFirewallStateForRemoval(ctx); err != nil {
		return fmt.Errorf(
			"refusing removal before verified firewall cleanup; the durable removal barrier and stopped exact firewall mutators are retained for recovery: %w",
			err,
		)
	}
	rsyslogOutcome, err := removeOwnedIntegrationArtifactsForRemoval()
	if err != nil {
		return fmt.Errorf(
			"refusing removal before exact generated integration cleanup and an attested rsyslog restart; every ambiguous artifact, the runtime socket, and the SELinux policy are preserved; the durable removal barrier is retained: %w",
			err,
		)
	}
	switch rsyslogOutcome {
	case integration.RsyslogPackageRemovalActiveQuiesced:
		if err := attestRuntimeSocketsAbsentForRemoval(); err != nil {
			return fmt.Errorf(
				"runtime socket absence could not be established after the producer stopped. SELinux policy and durable removal barrier are retained. Preserve the endpoint and have its owner resolve custody before retrying: %w",
				err,
			)
		}
		if err := removeOwnedRsyslogSELinuxPolicyForRemoval(); err != nil {
			return fmt.Errorf(
				"refusing removal before exact rsyslog SELinux policy cleanup; the producer is quiesced, the runtime socket is absent, and the durable removal barrier is retained: %w",
				err,
			)
		}
	case integration.RsyslogPackageRemovalOfflineAlreadyComplete, integration.RsyslogPackageRemovalOptionalAbsent:
		// Offline completion or proven optional-consumer absence attests the exact socket, every
		// SELinux provenance/transaction target, and any installed module
		// absent. Preserve the OFFLINE read-only contract by never invoking
		// the SELinux mutator. The independent package-manager cleanup of
		// prepared service artifacts and the runtime lock remains necessary.
	default:
		return fmt.Errorf(
			"refusing removal after an unrecognized rsyslog package-removal outcome %d; the runtime socket and SELinux policy are retained, and the durable removal barrier is retained",
			rsyslogOutcome,
		)
	}
	if err := requireRemovalTombstoneForCISPolicyRemoval(); err != nil {
		return fmt.Errorf(
			"refusing removal before exact CIS hardening policy cleanup because the durable removal barrier could not be reattested; CIS policies, prepared service artifacts, and runtime lock are retained: %w",
			err,
		)
	}
	if err := removeExactCISHardeningPoliciesForRemoval(); err != nil {
		return fmt.Errorf(
			"refusing removal before exact CIS hardening policy cleanup; the durable removal barrier, prepared service artifacts, and runtime lock are retained for retry: %w",
			err,
		)
	}
	if err := removeExactJournaldFragmentForRemoval(); err != nil {
		return fmt.Errorf("refusing removal before exact journald fragment retirement and verified logging activation; recovery resources and the durable removal barrier are retained: %w", err)
	}
	if err := verifyHistorical(); err != nil {
		return fmt.Errorf("host recovery remains incomplete after exact cleanup; prepared services, the product executable and the durable removal barrier are retained: %w", err)
	}
	if err := preflightKnownNFTPersistenceForRemoval(); err != nil {
		return fmt.Errorf("persistent firewall recovery remains incomplete; prepared services, the product executable and the durable removal barrier are retained: %w", err)
	}
	if err := retireGeneratedListsForRemoval(); err != nil {
		return fmt.Errorf("generated list retirement remains incomplete; preserve administrator input, the CLI and the removal barrier; inspect unmarked legacy files with 'sudo syswarden recover-removal --retain-legacy-lists': %w", err)
	}
	if err := retireCreatedProductLogsForRemoval(); err != nil {
		return fmt.Errorf("product log retirement remains incomplete; preserve the CLI and removal barrier; inspect legacy log retention with 'sudo syswarden recover-removal --retain-legacy-logs': %w", err)
	}
	if err := retireCreatedUISnapshotsForRemoval(); err != nil {
		return fmt.Errorf("UI snapshot retirement remains incomplete; preserve the CLI and removal barrier for explicit recovery: %w", err)
	}
	if err := retireRuntimeHistoryForRemoval(); err != nil {
		return fmt.Errorf("runtime history retirement remains incomplete; preserve the CLI and removal barrier: %w", err)
	}
	if err := removeEmptyFirewallWrapperStateForRemoval(); err != nil {
		return fmt.Errorf("compatibility receipt retirement remains incomplete; preserve the CLI and removal barrier: %w", err)
	}
	if err := retireActivationStateForRemoval(); err != nil {
		return fmt.Errorf("activation approval retirement remains incomplete; preserve ambiguous records, the CLI and removal barrier, then retry the original removal command after recovery: %w", err)
	}
	if err := retireAPKLaunchersForRemoval(); err != nil {
		return fmt.Errorf("APK launcher retirement remains incomplete; preserve inherited aliases, payload, the CLI and removal barrier: %w", err)
	}
	if err := removePristineDefaultConfigurationForRemoval(); err != nil {
		return fmt.Errorf("default configuration retirement remains incomplete; preserve the CLI and removal barrier: %w", err)
	}
	if err := removePreparedServiceArtifacts(); err != nil {
		return fmt.Errorf(
			"refusing removal after verified firewall cleanup because exact service artifacts could not be removed; the durable removal barrier is retained: %w",
			err,
		)
	}
	if err := removePreparedFirewallRuntimeLock(); err != nil {
		return fmt.Errorf(
			"refusing removal after verified firewall cleanup because the exact runtime lock could not be removed; the durable removal barrier is retained: %w",
			err,
		)
	}
	return nil
}

func quiesceForDebianPreparation(publish func() error) error {
	return quiesceFirewallRemoval(func() error {
		if err := preflightPackageWireGuardRemoval(); err != nil {
			return err
		}
		return publish()
	})
}

var coordinateDebianPreparation = system.CoordinateDebianRemovalPreparation

var attestDeclaredNativeCompletion = system.AttestHistoricalHostRemovalWithDeclaredCompletion

func attestNativeHistoricalRemoval(ctx context.Context) error {
	retained, err := checkAppliedCompletionForRemoval()
	if err != nil {
		return err
	}
	if retained {
		return attestDeclaredNativeCompletion(ctx, integration.VerifyDeclaredCompletionForRemoval)
	}
	return attestHistoricalHostRemovalComplete()
}

var retainAPKPayload bool

var preserveAPKRemovalPayload = system.PreserveAPKRemovalPayload
var observeAPKRecoveryPayload = system.ObserveAPKRecoveryPayload

var preparePackageRemovalCmd = &cobra.Command{
	Use:    "prepare-package-removal",
	Short:  "Publish the removal barrier and verify owned firewall cleanup",
	Hidden: true,
	Args:   cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if retainAPKPayload {
			path, coordinated, err := observeAPKRecoveryPayload(cmd.Context())
			if err != nil {
				return err
			}
			if !coordinated {
				if err := enforceNativeUpdateDebt(cmd); err != nil {
					return err
				}
				path, err = preserveAPKRemovalPayload()
			}
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "[INFO] Verified private APK recovery payload: %s\n", path)
			return err
		}
		if _, err := checkAppliedCompletionForRemoval(); err != nil {
			return fmt.Errorf("administrator completion requires review before removal: %w", err)
		}
		if err := preflightFirewallRemoval(); err != nil {
			return err
		}
		ctx := removalCommandContext(cmd)
		coordinated, err := coordinateDebianPreparation(ctx, quiesceForDebianPreparation)
		if err != nil {
			return err
		}
		switch coordinated {
		case system.DebianOperatorPrepared:
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "The removal barrier is active and the managed firewall services and writers are quiescent. Run the original Debian removal command to retire owned cron, firewall, integration, configuration, service and package artifacts.")
			return err
		case system.DebianRemovalNotApplicable:
			if err := quiesceFirewallRemoval(beginRemoval); err != nil {
				return err
			}
		case system.DebianNativeQuiesced:
			// The enrolled prerm published its original marker and stopped writers.
		default:
			return errors.New("unrecognized Debian removal preparation")
		}
		if err := retireVerifiedFirewallState(ctx, func() error { return attestNativeHistoricalRemoval(ctx) }); err != nil {
			return err
		}
		if err := attestRuntimeRetirementBeforeNativeErase(); err != nil {
			return fmt.Errorf("refusing native package erase while generated file retirement is incomplete; the CLI and removal barrier must remain available: %w", err)
		}
		return nil
	},
}

func init() {
	registeredAPKPackagePreparation = preparePackageRemovalCmd
	preparePackageRemovalCmd.Flags().BoolVar(&retainAPKPayload, "retain-apk-payload", false, "Preserve exact payload before an APK transaction without changing host policy")
	rootCmd.AddCommand(preparePackageRemovalCmd)
}
