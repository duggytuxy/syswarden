//go:build linux

package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"syswarden-cli/config"
	"syswarden-cli/pkg/system"
	"syswarden-cli/pkg/wireguardstate"
)

const ownedWireGuardMigrationSchema = "syswarden-owned-wireguard-inactive-migration-v1"

// OwnedWireGuardMigration describes inactive migration only. File commitment
// and an absent old runtime never assert active VPN traffic or peer access.
type OwnedWireGuardMigration struct {
	Systemd                  *OwnedSystemdWireGuardMigration          `json:"systemd,omitempty"`
	Schema                   string                                   `json:"schema"`
	State                    string                                   `json:"state"`
	Source                   wireguardstate.OwnedPolicySnapshot       `json:"source,omitzero"`
	Transition               wireguardstate.PolicyTransitionSnapshot  `json:"transition,omitzero"`
	Fence                    wireguardstate.OpenRCPolicyFenceSnapshot `json:"service_fence,omitzero"`
	Service                  system.OpenRCWireGuardPolicyHost         `json:"service,omitzero"`
	Runtime                  wireGuardSharedCleanupState              `json:"original_runtime,omitzero"`
	RuntimeActivationPending bool                                     `json:"runtime_activation_pending"`
	SafeToApply              bool                                     `json:"safe_to_apply"`
}

type ownedPolicyServiceGuard interface {
	Revalidate(context.Context) error
	Close() error
}
type ownedWireGuardMigrationHost struct {
	legacy         legacyWireGuardRecoveryHost
	lifecycle      func(context.Context) error
	inspectService func(context.Context) (system.OpenRCWireGuardPolicyHost, error)
	acquireService func(context.Context, system.OpenRCWireGuardPolicyHost, wireguardstate.OwnedPolicySnapshot, string) (ownedPolicyServiceGuard, error)
}

func productionOwnedWireGuardMigrationHost() ownedWireGuardMigrationHost {
	return ownedWireGuardMigrationHost{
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
		inspectService: system.InspectOpenRCWireGuardPolicyHost,
		acquireService: func(ctx context.Context, view system.OpenRCWireGuardPolicyHost, source wireguardstate.OwnedPolicySnapshot, approval string) (ownedPolicyServiceGuard, error) {
			return system.AcquireOpenRCWireGuardPolicyGuard(ctx, view, source, approval)
		},
	}
}
func (h ownedWireGuardMigrationHost) validate(ctx context.Context) error {
	if ctx == nil || h.lifecycle == nil || h.inspectService == nil || h.acquireService == nil {
		return errors.New("owned WireGuard migration dependencies are unavailable")
	}
	if err := h.legacy.validate(); err != nil {
		return err
	}
	if !h.legacy.isAlpine() {
		return errors.New("owned policy migration currently requires the qualified OpenRC service-start exclusion")
	}
	state, err := h.legacy.managerState()
	if err != nil || state != "ACTIVE" {
		return errors.Join(errors.New("owned policy migration requires the active native service manager"), err)
	}
	return errors.Join(ctx.Err(), h.lifecycle(ctx))
}
func (h ownedWireGuardMigrationHost) observe(ctx context.Context) (plan OwnedWireGuardMigration, err error) {
	if err = h.validate(ctx); err != nil {
		return
	}
	root, uid, gid := h.legacy.filesystemRoot, h.legacy.expectedUID, h.legacy.expectedGID
	plan = OwnedWireGuardMigration{Schema: ownedWireGuardMigrationSchema, RuntimeActivationPending: true}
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
	if plan.Source.Source.PolicyVersion != 0 || plan.Source.Manifest.OpenRCServiceLink == nil {
		return plan, errors.New("migration requires the exact manifest-owned v1 OpenRC configuration")
	}
	plan.Fence, err = wireguardstate.InspectOpenRCPolicyFence(root, uid, gid)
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
		plan.State = "pending"
	}
	if plan.Transition.Complete {
		plan.State = "complete"
	}
	plan.SafeToApply = true
	return plan, errors.Join(ctx.Err(), h.lifecycle(ctx))
}
func (h ownedWireGuardMigrationHost) requireNoInterface(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	present, err := h.legacy.inspectHistoricalInterface("wg-syswarden")
	if err != nil || present {
		return errors.Join(errors.New("owned WireGuard interface must remain absent during inactive migration"), err)
	}
	return ctx.Err()
}
func (h ownedWireGuardMigrationHost) inspect(ctx context.Context) (OwnedWireGuardMigration, error) {
	first, err := h.observe(ctx)
	if err != nil {
		return first, err
	}
	second, err := h.observe(ctx)
	if err != nil || !reflect.DeepEqual(first, second) {
		return OwnedWireGuardMigration{}, errors.Join(errors.New("owned WireGuard migration changed during review"), err)
	}
	return second, nil
}
func OwnedWireGuardMigrationSHA256(plan OwnedWireGuardMigration) (string, error) {
	if plan.Systemd != nil {
		if plan.Schema != ownedWireGuardMigrationSchema || plan.State != plan.Systemd.State || plan.RuntimeActivationPending != plan.Systemd.RuntimeActivationPending || plan.SafeToApply != plan.Systemd.SafeToApply {
			return "", errors.New("inconsistent systemd migration wrapper")
		}
		return OwnedSystemdWireGuardMigrationSHA256(*plan.Systemd)
	}

	if plan.Schema != ownedWireGuardMigrationSchema || !plan.RuntimeActivationPending {
		return "", errors.New("invalid inactive WireGuard migration plan")
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	return retirementDigest(raw), nil
}
func InspectOwnedWireGuardMigration(ctx context.Context) (OwnedWireGuardMigration, error) {
	if ctx == nil {
		return OwnedWireGuardMigration{}, errors.New("missing migration context")
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if !system.IsAlpine() {
		plan, err := productionOwnedSystemdWireGuardMigrationHost().inspect(bounded)
		return wrapOwnedSystemdWireGuardMigration(plan), err
	}
	return productionOwnedWireGuardMigrationHost().inspect(bounded)
}
func ApplyOwnedWireGuardMigration(ctx context.Context, approved string) (OwnedWireGuardMigration, error) {
	if ctx == nil {
		return OwnedWireGuardMigration{}, errors.New("missing migration context")
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if !system.IsAlpine() {
		plan, err := productionOwnedSystemdWireGuardMigrationHost().apply(bounded, approved)
		return wrapOwnedSystemdWireGuardMigration(plan), err
	}
	return productionOwnedWireGuardMigrationHost().apply(bounded, approved)
}
func (h ownedWireGuardMigrationHost) apply(ctx context.Context, approved string) (result OwnedWireGuardMigration, err error) {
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
	digest, err := OwnedWireGuardMigrationSHA256(plan)
	if err != nil || digest != approved || !plan.SafeToApply {
		return result, errors.Join(errors.New("inactive WireGuard migration approval is stale or no change is pending"), err)
	}
	fenceApproval := approved
	if plan.Fence.Intent != nil {
		fenceApproval = plan.Fence.ApprovalSHA256
	}
	service, err := h.acquireService(ctx, plan.Service, plan.Source, fenceApproval)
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
	// Exact file and runtime review is repeated after obtaining both real locks.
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
	currentFence, err := wireguardstate.InspectOpenRCPolicyFence(root, uid, gid)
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
	if currentFence.State == "absent" {
		if err := wireguardstate.BeginOpenRCPolicyFenceGuarded(root, plan.Source, fenceApproval, uid, gid, check); err != nil {
			return result, err
		}
		currentFence, err = wireguardstate.InspectOpenRCPolicyFence(root, uid, gid)
		if err != nil {
			return result, err
		}
	}
	if !currentFence.Published && !currentFence.Retired && currentFence.State != "retaining" {
		if err := wireguardstate.ContinueOpenRCPolicyFenceGuarded(root, currentFence, uid, gid, check); err != nil {
			return result, err
		}
	}
	if err := wireguardstate.ConfirmOpenRCPolicyFenceDurability(root, uid, gid, check); err != nil {
		return result, err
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
	currentFence, err = wireguardstate.InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil {
		return result, err
	}
	if !currentFence.Retired {
		if err := wireguardstate.RetireOpenRCPolicyFenceGuarded(root, currentFence, currentFiles, uid, gid, runtimeAbsent); err != nil {
			return result, err
		}
	}
	if err := wireguardstate.FinalizePolicyTransitionGuarded(root, currentFiles, uid, gid, runtimeAbsent); err != nil {
		return result, err
	}
	if err := wireguardstate.ConfirmInactiveOpenRCPolicyCompletion(root, uid, gid, runtimeAbsent); err != nil {
		return result, err
	}
	if err := service.Close(); err != nil {
		return result, err
	}
	result, err = h.inspect(ctx)
	if err != nil || result.State != "complete" {
		return result, errors.Join(fmt.Errorf("inactive WireGuard migration did not reach verified file completion"), err)
	}
	return result, nil
}

func wrapOwnedSystemdWireGuardMigration(plan OwnedSystemdWireGuardMigration) OwnedWireGuardMigration {
	return OwnedWireGuardMigration{Schema: ownedWireGuardMigrationSchema, State: plan.State, Systemd: &plan, RuntimeActivationPending: plan.RuntimeActivationPending, SafeToApply: plan.SafeToApply}
}
