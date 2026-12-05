//go:build linux

package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"syswarden-cli/config"
	"syswarden-cli/pkg/firewall"
	"syswarden-cli/pkg/integration"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

type activationExecutionKey struct{}

type activationCommandCustody interface {
	MarkApplied(context.Context) error
	Close() error
}

type activationExecution struct {
	command           *cobra.Command
	approval          *config.ActivationApproval
	custody           activationCommandCustody
	operation         string
	verifyAuthority   func(context.Context) error
	reviewedHost      func(context.Context) error
	completion        *integration.LegacyBashCompletionReview
	completionPlan    []byte
	completionPlanSHA string
	runtimeImage      activationExecutable
	phase             configurationActivationPhase
}

type configurationActivationPlan struct {
	CoreExecutableSHA256   string
	Schema                 string
	Operation              string
	NoRestart              bool
	PolicySHA256           string
	PreviousApprovalSHA256 string
	HostSHA256             string
	ObservationSHA256      string
	SSHConnectionSHA256    string
	SSHClientSHA256        string
	ModulePlan             []string
	Effects                []config.ConfigurationEffect
	HostSummary            []string
	LegacyCompletion       *integration.LegacyBashCompletionReview `json:",omitempty"`
}

var inspectActivationLegacyCompletion = integration.InspectLegacyBashCompletion
var applyActivationLegacyCompletion = integration.LegacyBashCompletionReview.Apply

var configActivateCmd = &cobra.Command{
	Use:   "activate",
	Short: "Review and explicitly approve activation of the complete TOML configuration",
	Long:  "Inspects the live target and complete TOML without mutation. A new or changed policy requires the exact displayed --approve-plan digest before install/reload may apply it. Approval does not grant dedicated SSH hardening or prove migration, access or final qualification.",
	Args:  cobra.NoArgs,
	RunE:  func(cmd *cobra.Command, args []string) error { return installCmd.RunE(cmd, args) },
}

// Both native families exclude activation while a durable transaction is unresolved.
var preflightAPKActivation = func(ctx context.Context) error {
	return errors.Join(system.PreflightAPKConfigurationActivation(ctx), config.VerifyNativeUpdateDebt(ctx))
}
var captureActivationPolicy = config.CaptureActivationPolicy
var captureActivationHost = func(ctx context.Context, backend string, selected, ha bool) (*system.ActivationHostObservation, error) {
	return system.CaptureActivationHostWithSelectedFeeds(ctx, backend, selected, ha, firewall.ObserveActivationNFT)
}
var preflightActivationFeedSelection = system.PreflightActivationFeedSelection
var preflightHistoricalDEBLoggingSocket = system.PreflightHistoricalDEBLoggingSocket

func firstLoggingBridgePreflight(configuration *config.Config, previous config.ActivationApprovalReview, coreSHA256 string) func(context.Context) error {
	if !configuration.WAAPEnabled || !configuration.LogBridgeEnabled {
		return nil
	}
	// An existing receipt permits inspection of the current candidate listener.
	// It never proves that the selected bridge owns the named socket.
	checkCandidate := previous.SHA256 != "" && previous.CoreExecutableSHA256 == coreSHA256
	return func(ctx context.Context) error {
		return preflightHistoricalDEBLoggingSocket(ctx, coreSHA256, checkCandidate)
	}
}

var prepareConfigurationActivationHook = prepareConfigurationActivation
var consumeApprovedOperationalConfigurationHook = consumeApprovedOperationalConfiguration

func activationOperation(cmd *cobra.Command) string {
	if cmd == configActivateCmd {
		return "install"
	}
	if cmd == installCmd {
		return "install"
	}
	if cmd == reloadCmd {
		return "reload"
	}
	return ""
}

func activationOperationAllowed(approved, requested string) bool {
	return approved == "install" && (requested == "install" || requested == "reload") || approved == "reload" && requested == "reload"
}

// A plan with no completion change retains the historical wire bytes and grants
// no authority to remove a future file. Keep the observation for runtime checks.
func addInstallCompletionEffect(plan *configurationActivationPlan, inspect func() (integration.LegacyBashCompletionReview, error)) (*integration.LegacyBashCompletionReview, error) {
	if plan.Operation != "install" {
		return nil, nil
	}
	review, err := inspect()
	if err != nil {
		return nil, fmt.Errorf("inspect optional legacy Bash completion before activation: %w", err)
	}
	switch review.Disposition {
	case "absent", "preserve":
	case "remove", "retain-operator":
		plan.LegacyCompletion = &review
		plan.Effects = append(plan.Effects, config.ConfigurationEffect{Area: "Shell completion", Detail: review.Detail()})
	default:
		return nil, errors.New("unrecognized legacy completion decision")
	}
	return &review, nil
}

func encodeActivationPlan(plan configurationActivationPlan) ([]byte, string, error) {
	raw, err := json.Marshal(plan)
	if err != nil {
		return nil, "", err
	}
	digest := sha256.Sum256(raw)
	return raw, hex.EncodeToString(digest[:]), nil
}

func activationPlanDigest(plan configurationActivationPlan) (string, error) {
	_, digest, err := encodeActivationPlan(plan)
	return digest, err
}

func activationEnvironmentDigest(name string) string {
	value, present := os.LookupEnv(name)
	raw, _ := json.Marshal(struct {
		Present bool
		Value   string
	}{present, value})
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

// This boundary runs before recovery, ParseConfig, dependency installation and
// every lifecycle RunE. Package hooks can consume existing approval but cannot
// mint it. An environment flag, profile, active service or --no-restart never
// supplies approval. The command's successful result is recorded separately.
func prepareConfigurationActivation(cmd *cobra.Command) (result error) {
	operation := activationOperation(cmd)
	if operation == "" {
		return errors.New("configuration activation command is not recognized")
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(ctx)
	if err := preflightAPKActivation(ctx); err != nil {
		return err
	}
	if err := preflightWireGuardPolicyTransition(); err != nil {
		return err
	}
	if err := enforceRemovalState(cmd); err != nil {
		return err
	}
	policy, err := captureActivationPolicy(ctx, configEditorRoot)
	if err != nil {
		return fmt.Errorf("capture complete activation policy before mutation: %w", err)
	}
	requested, err := cmd.Flags().GetString("approve-plan")
	if err != nil {
		return err
	}
	if operation == "reload" {
		suppressRestart, flagErr := cmd.Flags().GetBool("no-restart")
		if flagErr != nil {
			return flagErr
		}
		if err := validateActivationApprovalRestartScope(suppressRestart, requested); err != nil {
			return err
		}
	}
	current, err := policy.CurrentApproval(ctx)
	if err != nil {
		return fmt.Errorf("inspect existing activation approval: %w", err)
	}
	image, err := captureCoreActivationExecutable(ctx)
	if err != nil {
		return fmt.Errorf("inspect installed candidate before activation review: %w", err)
	}
	imageRetained := false
	defer func() {
		if !imageRetained {
			result = errors.Join(result, image.Close())
		}
	}()
	if operation == "reload" && requested == "" && current != nil && activationOperationAllowed(current.Review().Operation, operation) && current.Review().CoreExecutableSHA256 == image.SHA256() {
		if approval, verifyErr := policy.VerifyApproved(ctx); verifyErr == nil {
			configuration, err := policy.Configuration(ctx)
			if err != nil {
				return err
			}
			if err := preflightActivationFeedSelection(ctx, configuration.FirewallBackend, config.FeedRefreshSelected(configuration), configuration.HAEnabled); err != nil {
				return fmt.Errorf("inspect selected feed readiness before approved activation: %w", err)
			}
			loggingPreflight := firstLoggingBridgePreflight(configuration, current.Review(), image.SHA256())
			result = consumeConfigurationActivation(cmd, policy, approval, operation, loggingPreflight, image, nil)
			imageRetained = result == nil
			return result
		}
	}
	if current != nil && current.Review().Operation == "install" {
		old := current.Review()
		pending, err := integration.InspectPendingLegacyCompletion(old.PlanSHA256)
		if err != nil {
			return err
		}
		if pending {
			if operation != "install" || requested != old.PlanSHA256 {
				return fmt.Errorf("pending legacy completion retirement: review the original install plan, then run syswarden config activate --approve-plan %s to settle this effect", old.PlanSHA256)
			}
			if old.Applied || old.CoreExecutableSHA256 != image.SHA256() || os.Getenv("SYSWARDEN_PKG_INSTALL") == "1" {
				return errors.New("completion retirement needs the pending original install approval and its executable")
			}
			if err := readonlyConfigurationLifecyclePreflight(cmd); err != nil {
				return err
			}
			custody, err := policy.HoldApprovedUse(ctx, old.SHA256)
			if err != nil {
				return err
			}
			guard := func() error {
				return errors.Join(preflightAPKActivation(ctx), custody.Revalidate(ctx), image.Revalidate(ctx))
			}
			recoveryErr := integration.RecoverLegacyCompletion(old.PlanSHA256, guard)
			if err := errors.Join(recoveryErr, custody.Close()); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "The original legacy completion retirement was settled. Review the current installation plan separately.")
			requested = ""
		}
	}
	if operation == "reload" {
		suppressRestart, flagErr := cmd.Flags().GetBool("no-restart")
		if flagErr != nil {
			return flagErr
		}
		if suppressRestart {
			return errors.New("reload --no-restart requires exact existing approval; review changed policy with ordinary reload or config activate")
		}
	}
	if os.Getenv("SYSWARDEN_PKG_INSTALL") == "1" {
		return errors.New("native package hooks cannot approve new or changed policy; inspect package and runtime state, then review activation explicitly")
	}
	// New approval cannot silently recover an earlier operation. Existing
	// exact authority may enter its independently guarded recovery in root.
	if err := readonlyConfigurationLifecyclePreflight(cmd); err != nil {
		return err
	}
	review := policy.Review()
	if review.UnknownKeyCount != 0 || review.DeprecatedKeyCount != 0 {
		return errors.New("activation requires TOML without unknown or deprecated entries; inspect config validate and resolve them before approval")
	}
	configuration, err := policy.Configuration(ctx)
	if err != nil {
		return err
	}
	loggingPreflight := firstLoggingBridgePreflight(configuration, current.Review(), image.SHA256())
	if loggingPreflight != nil {
		if err := loggingPreflight(ctx); err != nil {
			return err
		}
	}
	host, err := captureActivationHost(ctx, configuration.FirewallBackend, config.FeedRefreshSelected(configuration), configuration.HAEnabled)
	if err != nil {
		return fmt.Errorf("inspect live activation prerequisites without changes: %w", err)
	}
	hostSHA256, err := policy.HostSHA256()
	if err != nil {
		return err
	}
	plan := configurationActivationPlan{
		Schema: "syswarden-command-activation-plan-v2", Operation: operation, CoreExecutableSHA256: image.SHA256(),
		PolicySHA256: review.Digest, HostSHA256: hostSHA256, ObservationSHA256: host.Digest(),
		SSHConnectionSHA256: activationEnvironmentDigest("SSH_CONNECTION"), SSHClientSHA256: activationEnvironmentDigest("SSH_CLIENT"),
		ModulePlan: review.ModulePlan, Effects: review.Effects, HostSummary: host.Summary(),
	}
	completion, err := addInstallCompletionEffect(&plan, inspectActivationLegacyCompletion)
	if err != nil {
		return err
	}
	if operation == "reload" {
		plan.NoRestart, err = cmd.Flags().GetBool("no-restart")
		if err != nil {
			return err
		}
	}
	if current != nil {
		plan.PreviousApprovalSHA256 = current.Review().SHA256
	}
	raw, digest, err := encodeActivationPlan(plan)
	if err != nil {
		return err
	}
	if plan.LegacyCompletion != nil && plan.LegacyCompletion.Disposition == "remove" {
		if _, err := config.VerifyLegacyCompletionInstallPlan(raw, digest); err != nil {
			return err
		}
	}
	output := cmd.OutOrStdout()
	fmt.Fprintf(output, "Configuration activation plan for %s (%d complete TOML inputs).\n", operation, review.InputCount)
	for _, line := range plan.ModulePlan {
		fmt.Fprintln(output, line)
	}
	fmt.Fprintf(output, "Candidate core executable SHA256: %s\n", plan.CoreExecutableSHA256)
	fmt.Fprintln(output, "Observed live service, scheduling and interface state:")
	for _, line := range plan.HostSummary {
		fmt.Fprintln(output, "- "+line)
	}
	fmt.Fprintln(output, "Authorized operation effects if this plan is explicitly approved:")
	for _, effect := range plan.Effects {
		fmt.Fprintf(output, "- %s: %s\n", effect.Area, effect.Detail)
	}
	fmt.Fprintln(output, "Independent ownership, kernel transaction and SSH access checks remain mandatory. This plan is not a kernel-rule diff or migration acceptance.")
	fmt.Fprintf(output, "Activation plan SHA256: %s\n", digest)
	if requested == "" {
		return fmt.Errorf("no change applied; review this plan, then repeat %q with --approve-plan %s", cmd.CommandPath(), digest)
	}
	if requested != digest {
		return errors.New("activation approval does not match the current exact plan; no change applied")
	}
	reviewedHost := func(check context.Context) error {
		if loggingPreflight != nil {
			if err := loggingPreflight(check); err != nil {
				return err
			}
		}
		if err := preflightAPKActivation(check); err != nil {
			return err
		}
		if err := readonlyConfigurationLifecyclePreflight(cmd); err != nil {
			return err
		}
		if plan.SSHConnectionSHA256 != activationEnvironmentDigest("SSH_CONNECTION") || plan.SSHClientSHA256 != activationEnvironmentDigest("SSH_CLIENT") {
			return errors.New("administrator connection context changed after activation review")
		}
		if current != nil && current.Review().Operation == "install" {
			pending, err := integration.InspectPendingLegacyCompletion(current.Review().PlanSHA256)
			if err != nil || pending {
				return errors.Join(errors.New("previous completion retirement must be settled before replacing its approval"), err)
			}
		}
		if plan.LegacyCompletion != nil {
			if err := plan.LegacyCompletion.CheckReservation(digest); err != nil {
				return err
			}
		}
		if completion != nil {
			now, err := inspectActivationLegacyCompletion()
			if err != nil || now != *completion {
				return errors.Join(errors.New("legacy Bash completion changed after activation review"), err)
			}
		}
		return errors.Join(host.Revalidate(check), image.Revalidate(check))
	}
	request := config.ActivationApprovalRequest{
		CoreExecutableSHA256: plan.CoreExecutableSHA256, PlanSHA256: digest, ApprovedPlanSHA256: requested, PreviousApprovalSHA256: plan.PreviousApprovalSHA256, Operation: operation,
	}
	if completion != nil && completion.Disposition == "retain-operator" {
		bound := config.LegacyCompletionDecision(*completion)
		request.LegacyCompletionRetention = &bound
		request.LegacyCompletionPlan = raw
	}
	approval, err := policy.Approve(ctx, request, func() error { return reviewedHost(ctx) })
	if err != nil {
		return fmt.Errorf("activation approval did not authorize host effects: %w", err)
	}
	result = consumeConfigurationActivation(cmd, policy, approval, operation, reviewedHost, image, completion)
	if result == nil {
		execution := configurationActivationExecution(cmd)
		execution.completionPlan = raw
		execution.completionPlanSHA = approval.Review().PlanSHA256
	}
	imageRetained = result == nil
	return result
}

func consumeConfigurationActivation(cmd *cobra.Command, policy *config.ActivationPolicy, approval *config.ActivationApproval, operation string, reviewedHost func(context.Context) error, image activationExecutable, completion *integration.LegacyBashCompletionReview) (result error) {
	if !activationOperationAllowed(approval.Review().Operation, operation) {
		return errors.New("activation approval does not permit this operation")
	}
	if reviewedHost != nil {
		if err := reviewedHost(cmd.Context()); err != nil {
			return fmt.Errorf("activation host changed before approval consumption: %w", err)
		}
	}
	if approval.Review().CoreExecutableSHA256 == "" || approval.Review().CoreExecutableSHA256 != image.SHA256() {
		return errors.New("installed core requires its own exact executable-bound activation approval")
	}
	custody, err := policy.HoldApprovedUse(cmd.Context(), approval.Review().SHA256)
	if err != nil {
		return err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, custody.Close())
		}
	}()
	consumed, err := policy.UseApproved(cmd.Context())
	if err != nil {
		return err
	}
	if consumed.Review().SHA256 != approval.Review().SHA256 {
		return errors.New("activation approval changed before consumption")
	}
	verifyAuthority := func(check context.Context) error {
		if err := preflightAPKActivation(check); err != nil {
			return err
		}
		return errors.Join(custody.Revalidate(check), image.Revalidate(check))
	}
	if reviewedHost != nil {
		if err := reviewedHost(cmd.Context()); err != nil {
			return fmt.Errorf("activation host changed during approval consumption: %w", err)
		}
	}
	if err := verifyAuthority(cmd.Context()); err != nil {
		return err
	}
	cmd.SetContext(context.WithValue(cmd.Context(), activationExecutionKey{}, &activationExecution{
		command: cmd, approval: consumed, custody: custody, operation: operation, runtimeImage: image, completion: completion,
		verifyAuthority: verifyAuthority, reviewedHost: reviewedHost, phase: activationPrepared,
	}))
	return nil
}

func configurationActivationExecution(cmd *cobra.Command) *activationExecution {
	if cmd == nil || cmd.Context() == nil {
		return nil
	}
	execution, _ := cmd.Context().Value(activationExecutionKey{}).(*activationExecution)
	return execution
}

func revalidateConfigurationActivation(cmd *cobra.Command) error {
	execution := configurationActivationExecution(cmd)
	if execution == nil || execution.verifyAuthority == nil {
		return errors.New("captured activation approval is unavailable")
	}
	if execution.phase == activationFailed || execution.phase == activationFinished {
		return errors.New("activation command execution cannot be reused after failure or completion")
	}
	return execution.verifyAuthority(cmd.Context())
}

func markConfigurationActivationApplied(cmd *cobra.Command) error {
	execution := configurationActivationExecution(cmd)
	if execution == nil || execution.approval == nil || execution.custody == nil || execution.phase != activationApplying {
		return errors.New("cannot record applied configuration before its guarded application phase")
	}
	if err := revalidateConfigurationActivation(cmd); err != nil {
		return err
	}
	noDaemonRestart := false
	if execution.operation == "reload" {
		var err error
		noDaemonRestart, err = cmd.Flags().GetBool("no-restart")
		if err != nil {
			return err
		}
	}
	// Loader-only execution cannot create successful whole-runtime evidence,
	// even when it consumes a pending ordinary reload approval.
	if noDaemonRestart {
		execution.phase = activationFinished
		return nil
	}
	if err := verifyActivatedCore(cmd); err != nil {
		execution.phase = activationFailed
		return err
	}
	// A firewall service reload inside install cannot claim that the parent
	// install completed. Existing applied install approval remains unchanged.
	if execution.operation == "reload" && execution.approval.Review().Operation == "install" {
		execution.phase = activationFinished
		return nil
	}
	if err := execution.custody.MarkApplied(cmd.Context()); err != nil {
		execution.phase = activationFailed
		return err
	}
	execution.phase = activationFinished
	return nil
}

func init() {
	installCmd.Flags().String("approve-plan", "", "exact SHA-256 from the current standalone scheduling-file review or runtime activation review")
	for _, command := range []*cobra.Command{reloadCmd, configActivateCmd} {
		command.Flags().String("approve-plan", "", "exact SHA256 of the reviewed current activation plan; never implied by package installation")
	}
	configCmd.AddCommand(configActivateCmd)
}

// Scheduled feeds, HA and interactive runtime mutations consume existing exact
// authority. They cannot turn an edited TOML into a new activation path.
func consumeApprovedOperationalConfiguration(cmd *cobra.Command) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := preflightAPKActivation(ctx); err != nil {
		return err
	}
	policy, err := captureActivationPolicy(ctx, configEditorRoot)
	if err != nil {
		return err
	}
	approval, err := policy.VerifyApproved(ctx)
	if err != nil {
		return fmt.Errorf("runtime command requires exact previously approved TOML; review config activate or reload first: %w", err)
	}
	custody, err := policy.HoldApprovedUse(ctx, approval.Review().SHA256)
	if err != nil {
		return err
	}
	return retainOperationalConfiguration(cmd, custody, func(check context.Context) error {
		if cmd == updateFeedsCmd {
			if err := custody.VerifyApplied(check); err != nil {
				return err
			}
		}
		consumed, err := policy.UseApproved(check)
		if err != nil {
			return fmt.Errorf("runtime command requires exact previously approved TOML; review config activate or reload first: %w", err)
		}
		if consumed.Review().SHA256 != approval.Review().SHA256 {
			return errors.New("operational configuration approval changed before consumption")
		}
		return preflightAPKActivation(check)
	})
}

func operationalConfigurationApprovalRequired(cmd *cobra.Command) bool {
	if !commandRequiresAutomaticConfigLoad(cmd) || configurationInspectionCommand(cmd) {
		return false
	}
	top := topLevelCommand(cmd)
	if top == nil {
		return false
	}
	switch top.Name() {
	case "uninstall", "prepare-package-removal", "recover-removal", "recover-wireguard", "update":
		// Explicit recovery/removal have independent authority and must remain
		// usable when approved configuration has become unavailable.
		return false
	}
	return activationOperation(cmd) == ""
}

func validateActivationApprovalRestartScope(noRestart bool, requested string) error {
	if noRestart && requested != "" {
		return errors.New("--no-restart can only consume existing approval; review new policy with config activate or ordinary reload")
	}
	return nil
}

var inspectActivationServiceManagerState = system.ServiceManagerRuntimeState

// Existing package upgrades may defer entirely when the host manager is
// offline. An active package hook has no candidate-specific activation plan;
// refuse before its service-pair observer can execute a native manager query.
func refuseUnapprovedActiveNativeInstall() error {
	if os.Getenv("SYSWARDEN_PKG_INSTALL") != "1" || os.Getenv("SYSWARDEN_NATIVE_INSTALL_PHASE") != "upgrade" {
		return nil
	}
	state, err := inspectActivationServiceManagerState()
	if err != nil {
		return err
	}
	if state != "OFFLINE" {
		return errors.New("active native package activation requires a candidate-specific reviewed plan; inspect package and runtime state before continuing")
	}
	return nil
}

// Close on every command outcome, including preparation failures before RunE.
// Retain all durable evidence; dropping this process lease grants no recovery.
func closeConfigurationActivation(cmd *cobra.Command, result error) error {
	result = closeOperationalConfiguration(cmd, result)
	execution := configurationActivationExecution(cmd)
	if execution != nil && execution.custody != nil {
		if result == nil && execution.phase != activationFinished {
			result = errors.New("activation command returned without verified operation completion")
		}
		result = errors.Join(result, execution.custody.Close())
		if execution.runtimeImage != nil {
			result = errors.Join(result, execution.runtimeImage.Close())
			execution.runtimeImage = nil
		}
		execution.custody = nil
	}
	recordConfigurationActivationFailure(cmd, result)
	return result
}
