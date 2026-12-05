//go:build linux

package network

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"syswarden-cli/config"
	"syswarden-cli/pkg/system"
	"syswarden-cli/pkg/wireguardstate"
)

const ownedSystemdWireGuardMigrationSchema = "syswarden-owned-systemd-wireguard-inactive-migration-v1"

// OwnedSystemdWireGuardMigration describes inactive migration only. File commitment
// and an absent old runtime never assert active VPN traffic or peer access.
type OwnedSystemdWireGuardMigration struct {
	Schema                   string                                    `json:"schema"`
	State                    string                                    `json:"state"`
	Source                   wireguardstate.OwnedPolicySnapshot        `json:"source"`
	Transition               wireguardstate.PolicyTransitionSnapshot   `json:"transition"`
	Fence                    wireguardstate.SystemdPolicyFenceSnapshot `json:"service_fence"`
	Service                  system.SystemdWireGuardPolicyHost         `json:"service"`
	Runtime                  wireGuardSharedCleanupState               `json:"original_runtime"`
	RuntimeActivationPending bool                                      `json:"runtime_activation_pending"`
	SafeToApply              bool                                      `json:"safe_to_apply"`
}

type ownedSystemdWireGuardMigrationHost struct {
	legacy         legacyWireGuardRecoveryHost
	lifecycle      func(context.Context) error
	inspectService func(context.Context) (system.SystemdWireGuardPolicyHost, error)
	reloadManager  func(context.Context, func() error, func() error) error
	acquireService func(context.Context, system.SystemdWireGuardPolicyHost, wireguardstate.OwnedPolicySnapshot, string, bool) (ownedPolicyServiceGuard, error)
}

func productionOwnedSystemdWireGuardMigrationHost() ownedSystemdWireGuardMigrationHost {
	return ownedSystemdWireGuardMigrationHost{
		legacy: productionLegacyWireGuardRecoveryHost(),
		lifecycle: func(ctx context.Context) error {
			if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
				return err
			}
			if err := system.PreflightAPKConfigurationActivation(ctx); err != nil {
				return err
			}
			present, err := system.InspectRemovalTombstone()
			if err != nil {
				return err
			}
			if present {
				return errors.New("finish product removal before preserving an inactive WireGuard policy")
			}
			return nil
		},
		inspectService: system.InspectSystemdWireGuardPolicyHost,
		reloadManager:  system.ReloadSystemdWireGuardPolicyManager,
		acquireService: func(ctx context.Context, view system.SystemdWireGuardPolicyHost, source wireguardstate.OwnedPolicySnapshot, approval string, requireMask bool) (ownedPolicyServiceGuard, error) {
			return system.AcquireSystemdWireGuardPolicyGuard(ctx, view, source, approval, requireMask)
		},
	}
}
func (h ownedSystemdWireGuardMigrationHost) validate(ctx context.Context) error {
	if ctx == nil || h.lifecycle == nil || h.inspectService == nil || h.acquireService == nil || h.reloadManager == nil {
		return errors.New("owned WireGuard migration dependencies are unavailable")
	}
	if err := h.legacy.validate(); err != nil {
		return err
	}
	if h.legacy.isAlpine() {
		return errors.New("systemd policy migration requires the systemd host coordinator")
	}
	state, err := h.legacy.managerState()
	if err != nil || state != "ACTIVE" {
		return errors.Join(errors.New("owned policy migration requires the active native service manager"), err)
	}
	return errors.Join(ctx.Err(), h.lifecycle(ctx))
}
func (h ownedSystemdWireGuardMigrationHost) observe(ctx context.Context) (plan OwnedSystemdWireGuardMigration, err error) {
	if err = h.validate(ctx); err != nil {
		return
	}
	root, uid, gid := h.legacy.filesystemRoot, h.legacy.expectedUID, h.legacy.expectedGID
	plan = OwnedSystemdWireGuardMigration{Schema: ownedSystemdWireGuardMigrationSchema, RuntimeActivationPending: true}
	plan.Transition, err = wireguardstate.InspectPolicyTransition(root, uid, gid)
	if err != nil {
		return
	}
	if plan.Transition.State == "" {
		plan.Source, err = wireguardstate.InspectOwnedPolicy(root, uid, gid)
	} else {
		plan.Source, err = plan.Transition.OriginalPolicy()
	}
	if err != nil {
		return
	}
	if plan.Source.Source.PolicyVersion != 0 || plan.Source.Manifest.OpenRCServiceLink != nil {
		return plan, errors.New("migration requires the exact manifest-owned v1 systemd configuration")
	}
	plan.Fence, err = wireguardstate.InspectSystemdPolicyFence(root, uid, gid)
	if err != nil {
		return
	}
	if plan.Fence.Intent != nil && !plan.Fence.BindsOwnedPolicy(plan.Source, plan.Fence.ApprovalSHA256) {
		return plan, errors.New("WireGuard service fence belongs to another policy transition")
	}
	if plan.Transition.State != "" && plan.Fence.Intent == nil {
		return plan, errors.New("WireGuard file transition has no retained service fence")
	}
	if plan.Transition.Complete && !plan.Fence.Retired {
		return plan, errors.New("WireGuard policy completion has an incomplete service fence")
	}
	plan.Service, err = h.inspectService(ctx)
	if err != nil {
		return
	}
	if err = h.requireNoInterface(ctx); err != nil {
		return
	}
	plan.Runtime, err = inspectWireGuardSharedCleanup(ctx, h.legacy.nftRunner, plan.Source.Source)
	if err != nil {
		return
	}
	if !plan.Source.Source.SharedForward && len(plan.Runtime.Forward.Rules) != 0 {
		return plan, errors.New("shared forwarding has no source policy authority")
	}
	if plan.Transition.State != "" && plan.Transition.State != "intent" && (plan.Runtime.TableHandle != 0 || len(plan.Runtime.Forward.Rules) != 0) {
		return plan, errors.New("owned runtime reappeared after policy publication began")
	}
	plan.State = "ready"
	if plan.Fence.Intent != nil {
		plan.State = "publish-service-mask"
	}
	if plan.Fence.Published {
		plan.State = "reload-service-mask"
		if plan.Service.MaskAcknowledged {
			plan.State = "fenced"
		}
	}
	if plan.Fence.State == "retaining" {
		plan.State = "retire-service-mask"
	}
	if plan.Fence.Retired {
		plan.State = "finalize"
		if plan.Service.ManagerReloadRequired {
			plan.State = "reload-retired-mask"
		} else if plan.Transition.Complete {
			plan.State = "complete"
		}
	}
	plan.SafeToApply = true
	return plan, errors.Join(ctx.Err(), h.lifecycle(ctx))
}
func (h ownedSystemdWireGuardMigrationHost) requireNoInterface(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	present, err := h.legacy.inspectHistoricalInterface("wg-syswarden")
	if err != nil || present {
		return errors.Join(errors.New("owned WireGuard interface must remain absent during inactive migration"), err)
	}
	return ctx.Err()
}
func (h ownedSystemdWireGuardMigrationHost) inspect(ctx context.Context) (OwnedSystemdWireGuardMigration, error) {
	first, err := h.observe(ctx)
	if err != nil {
		return first, err
	}
	second, err := h.observe(ctx)
	if err != nil || !reflect.DeepEqual(first, second) {
		return OwnedSystemdWireGuardMigration{}, errors.Join(errors.New("owned WireGuard migration changed during review"), err)
	}
	return second, nil
}
func OwnedSystemdWireGuardMigrationSHA256(plan OwnedSystemdWireGuardMigration) (string, error) {
	if plan.Schema != ownedSystemdWireGuardMigrationSchema || !plan.RuntimeActivationPending {
		return "", errors.New("invalid inactive WireGuard migration plan")
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	return retirementDigest(raw), nil
}
func InspectOwnedSystemdWireGuardMigration(ctx context.Context) (OwnedSystemdWireGuardMigration, error) {
	if ctx == nil {
		return OwnedSystemdWireGuardMigration{}, errors.New("missing migration context")
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return productionOwnedSystemdWireGuardMigrationHost().inspect(bounded)
}
func ApplyOwnedSystemdWireGuardMigration(ctx context.Context, approved string) (OwnedSystemdWireGuardMigration, error) {
	if ctx == nil {
		return OwnedSystemdWireGuardMigration{}, errors.New("missing migration context")
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return productionOwnedSystemdWireGuardMigrationHost().apply(bounded, approved)
}
func (h ownedSystemdWireGuardMigrationHost) apply(ctx context.Context, approved string) (result OwnedSystemdWireGuardMigration, err error) {
	if !wireGuardOwnershipTokenName.MatchString(approved) {
		return result, errors.New("inactive migration requires the exact reviewed SHA-256")
	}
	if err = h.validate(ctx); err != nil {
		return
	}
	release, err := h.legacy.guard()
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, release()) }()
	plan, err := h.inspect(ctx)
	if err != nil {
		return result, err
	}
	digest, err := OwnedSystemdWireGuardMigrationSHA256(plan)
	if err != nil || digest != approved || !plan.SafeToApply {
		return result, errors.Join(errors.New("inactive WireGuard migration approval is stale or no change is pending"), err)
	}
	fenceApproval := approved
	if plan.Fence.Intent != nil {
		fenceApproval = plan.Fence.ApprovalSHA256
	}
	service, err := h.acquireService(ctx, plan.Service, plan.Source, fenceApproval, plan.State == "fenced")
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, service.Close()) }()
	root, uid, gid := h.legacy.filesystemRoot, h.legacy.expectedUID, h.legacy.expectedGID
	check := func() error {
		if err := errors.Join(ctx.Err(), h.lifecycle(ctx), service.Revalidate(ctx), h.requireNoInterface(ctx)); err != nil {
			return err
		}
		state, err := wireguardstate.InspectPolicyTransition(root, uid, gid)
		if err != nil {
			return err
		}
		var original wireguardstate.OwnedPolicySnapshot
		if state.State == "" {
			original, err = wireguardstate.InspectOwnedPolicy(root, uid, gid)
		} else {
			original, err = state.OriginalPolicy()
		}
		if err != nil || !reflect.DeepEqual(original, plan.Source) {
			return errors.Join(errors.New("exact original WireGuard policy custody changed"), err)
		}
		return nil
	}
	// Repeat exact file and runtime review after acquiring the product mutation
	// lock and the independently observed native service fence.
	currentFiles, err := wireguardstate.InspectPolicyTransition(root, uid, gid)
	if err != nil || !reflect.DeepEqual(currentFiles, plan.Transition) {
		return result, errors.Join(errors.New("WireGuard files changed before guarded apply"), err)
	}
	if currentFiles.State == "" {
		current, err := wireguardstate.InspectOwnedPolicy(root, uid, gid)
		if err != nil || !reflect.DeepEqual(current, plan.Source) {
			return result, errors.Join(errors.New("WireGuard source changed before guarded apply"), err)
		}
	}
	currentFence, err := wireguardstate.InspectSystemdPolicyFence(root, uid, gid)
	if err != nil || !reflect.DeepEqual(currentFence, plan.Fence) {
		return result, errors.Join(errors.New("WireGuard fence changed before guarded apply"), err)
	}
	currentRuntime, err := inspectWireGuardSharedCleanup(ctx, h.legacy.nftRunner, plan.Source.Source)
	if err != nil || !reflect.DeepEqual(currentRuntime, plan.Runtime) {
		return result, errors.Join(errors.New("WireGuard runtime changed after review"), err)
	}
	if err := check(); err != nil {
		return result, err
	}
	// Reestablish exact retained durability before manager effects or final
	// transaction retirement, including recovery after a visible rename whose
	// directory fsync was interrupted.
	if currentFence.Intent != nil {
		if err := wireguardstate.ConfirmSystemdPolicyFenceDurability(root, uid, gid, check); err != nil {
			return result, err
		}
	}
	if currentFiles.State != "" {
		if err := wireguardstate.ConfirmPolicyTransitionDurability(root, uid, gid, check); err != nil {
			return result, err
		}
	}
	if plan.State == "reload-service-mask" || plan.State == "reload-retired-mask" {
		// The reviewed operation is only daemon-reload. Its generator output
		// can be recreated legitimately; never transfer the earlier manager
		// observation into authority for subsequent native policy effects.
		after := func() error {
			if err := errors.Join(ctx.Err(), h.lifecycle(ctx), h.requireNoInterface(ctx)); err != nil {
				return err
			}
			current, err := h.inspect(ctx)
			if err != nil || !reflect.DeepEqual(current.Source, plan.Source) || !reflect.DeepEqual(current.Fence, plan.Fence) || !reflect.DeepEqual(current.Transition, plan.Transition) || !reflect.DeepEqual(current.Runtime, plan.Runtime) {
				return errors.Join(errors.New("systemd reload changed the approved retained policy or runtime"), err)
			}
			if current.Service.ManagerReloadRequired {
				return errors.New("systemd reload has no complete manager acknowledgement")
			}
			result = current
			return nil
		}
		if err := h.reloadManager(ctx, check, after); err != nil {
			return result, err
		}
		return result, nil
	}
	if plan.State == "finalize" || plan.State == "complete" {
		if currentRuntime.TableHandle != 0 || len(currentRuntime.Forward.Rules) != 0 || !currentFence.Retired || plan.Service.MaskAcknowledged || plan.Service.ManagerReloadRequired {
			return result, errors.New("systemd completion lacks inactive runtime and acknowledged fence retirement")
		}
		completeCheck := func() error {
			if err := check(); err != nil {
				return err
			}
			current, err := inspectWireGuardSharedCleanup(ctx, h.legacy.nftRunner, plan.Source.Source)
			if err != nil || current.TableHandle != 0 || len(current.Forward.Rules) != 0 || current.Forward.ChainHandle != plan.Runtime.Forward.ChainHandle || current.Forward.ChainSHA256 != plan.Runtime.Forward.ChainSHA256 {
				return errors.Join(errors.New("systemd finalization lost inactive runtime or shared-chain custody"), err)
			}
			return nil
		}
		if err := wireguardstate.FinalizePolicyTransitionGuarded(root, currentFiles, uid, gid, completeCheck); err != nil {
			return result, err
		}
		if err := wireguardstate.ConfirmInactiveSystemdPolicyCompletion(root, uid, gid, completeCheck); err != nil {
			return result, err
		}
		if err := service.Close(); err != nil {
			return result, err
		}
		return h.inspect(ctx)
	}
	if currentFence.State == "absent" {
		if err := wireguardstate.BeginSystemdPolicyFenceGuarded(root, plan.Source, fenceApproval, uid, gid, check); err != nil {
			return result, err
		}
		currentFence, err = wireguardstate.InspectSystemdPolicyFence(root, uid, gid)
		if err != nil {
			return result, err
		}
	}
	if !currentFence.Published && !currentFence.Retired && currentFence.State != "retaining" {
		if err := wireguardstate.ContinueSystemdPolicyFenceGuarded(root, currentFence, uid, gid, check); err != nil {
			return result, err
		}
	}
	if err := wireguardstate.ConfirmSystemdPolicyFenceDurability(root, uid, gid, check); err != nil {
		return result, err
	}
	if plan.State != "fenced" && plan.State != "retire-service-mask" {
		// Publication is the complete scope of this approval. A later review
		// must independently witness the manager-enforced persistent mask.
		if err := service.Close(); err != nil {
			return result, err
		}
		return h.inspect(ctx)
	}
	if currentFiles.State == "" {
		if err := wireguardstate.BeginPolicyTransitionGuarded(root, plan.Source, uid, gid, check); err != nil {
			return result, err
		}
	}
	if err := wireguardstate.ConfirmPolicyTransitionDurability(root, uid, gid, check); err != nil {
		return result, err
	}
	// A published persistent fence and durable file intent precede any exact
	// native runtime retirement. Repeating a reviewed absent retirement is a no-op.
	if err := check(); err != nil {
		return result, err
	}
	if err := cleanupWireGuardSharedRuntime(ctx, h.legacy.nftRunner, plan.Source.Source, check, check); err != nil {
		return result, err
	}
	runtimeAbsent := func() error {
		if err := check(); err != nil {
			return err
		}
		current, err := inspectWireGuardSharedCleanup(ctx, h.legacy.nftRunner, plan.Source.Source)
		if err != nil || current.TableHandle != 0 || len(current.Forward.Rules) != 0 || current.Forward.ChainHandle != plan.Runtime.Forward.ChainHandle || current.Forward.ChainSHA256 != plan.Runtime.Forward.ChainSHA256 {
			return errors.Join(errors.New("inactive WireGuard runtime or shared chain changed"), err)
		}
		return nil
	}
	currentFiles, err = wireguardstate.InspectPolicyTransition(root, uid, gid)
	if err != nil {
		return result, err
	}
	if !currentFiles.FilesCommitted && !currentFiles.Complete {
		if err := wireguardstate.ContinuePolicyTransitionGuarded(root, currentFiles, uid, gid, runtimeAbsent); err != nil {
			return result, err
		}
		currentFiles, err = wireguardstate.InspectPolicyTransition(root, uid, gid)
		if err != nil {
			return result, err
		}
	}
	currentFence, err = wireguardstate.InspectSystemdPolicyFence(root, uid, gid)
	if err != nil {
		return result, err
	}
	if !currentFence.Retired {
		if err := wireguardstate.RetireSystemdPolicyFenceGuarded(root, currentFence, currentFiles, uid, gid, runtimeAbsent); err != nil {
			return result, err
		}
	}
	if err := service.Close(); err != nil {
		return result, err
	}
	return h.inspect(ctx)
}
