//go:build linux

package network

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"syswarden-cli/pkg/system"
	"syswarden-cli/pkg/wireguardstate"
	"time"
)

const wireGuardLineagePlanSchema = "syswarden-wireguard-lineage-retirement-plan-v1"

// WireGuardLineageRetirementPlan is a metadata-only review after owned removal.
// Archival preserves recovery bytes and grants no permission to activate or
// overwrite later administrator configuration during a fresh installation.
type WireGuardLineageRetirementPlan struct {
	Schema                   string                                   `json:"schema"`
	State                    string                                   `json:"state"`
	Lineage                  wireguardstate.LineageRetirementSnapshot `json:"lineage"`
	Service                  system.WireGuardLineageHost              `json:"service"`
	OriginalRuntime          wireGuardSharedCleanupState              `json:"original_runtime"`
	SuccessorRuntime         wireGuardSharedCleanupState              `json:"successor_runtime"`
	SafeToApply              bool                                     `json:"safe_to_apply"`
	RuntimeActivationPending bool                                     `json:"runtime_activation_pending"`
}

type wireGuardLineageHost struct {
	legacy         legacyWireGuardRecoveryHost
	lifecycle      func(context.Context) error
	inspectService func(context.Context, string) (system.WireGuardLineageHost, error)
	acquireService func(context.Context, system.WireGuardLineageHost) (ownedPolicyServiceGuard, error)
	inspectFiles   func(string, uint32, uint32) (wireguardstate.LineageRetirementSnapshot, error)
	begin          func(string, wireguardstate.LineageRetirementSnapshot, string, uint32, uint32, func() error) (wireguardstate.LineageRetirementSnapshot, error)
	resume         func(string, wireguardstate.LineageRetirementSnapshot, uint32, uint32, func() error) (wireguardstate.LineageRetirementSnapshot, error)
}

func productionWireGuardLineageHost() wireGuardLineageHost {
	return wireGuardLineageHost{
		legacy:         productionLegacyWireGuardRecoveryHost(),
		lifecycle:      productionOwnedWireGuardMigrationHost().lifecycle,
		inspectService: system.InspectWireGuardLineageHost,
		acquireService: func(ctx context.Context, expected system.WireGuardLineageHost) (ownedPolicyServiceGuard, error) {
			return system.AcquireWireGuardLineageGuard(ctx, expected)
		},
		inspectFiles: wireguardstate.InspectLineageRetirement,
		begin:        wireguardstate.BeginLineageRetirementGuarded,
		resume:       wireguardstate.ContinueLineageRetirementGuarded,
	}
}
func (h wireGuardLineageHost) validate(ctx context.Context) error {
	if ctx == nil || h.lifecycle == nil || h.inspectService == nil || h.acquireService == nil || h.inspectFiles == nil || h.begin == nil || h.resume == nil {
		return errors.New("lineage retirement dependencies are incomplete")
	}
	if err := h.legacy.validate(); err != nil {
		return err
	}
	state, err := h.legacy.managerState()
	if err != nil || state != "ACTIVE" {
		return errors.Join(errors.New("lineage retirement requires the active native manager"), err)
	}
	return errors.Join(ctx.Err(), h.lifecycle(ctx))
}
func (h wireGuardLineageHost) noInterface(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	present, err := h.legacy.inspectHistoricalInterface("wg-syswarden")
	if err != nil || present {
		return errors.Join(errors.New("owned WireGuard runtime must be removed before lineage archival"), err)
	}
	return ctx.Err()
}
func (h wireGuardLineageHost) runtime(ctx context.Context, identity wireguardstate.ServerConfigurationIdentity) (wireGuardSharedCleanupState, error) {
	state, err := inspectWireGuardSharedCleanup(ctx, h.legacy.nftRunner, identity)
	if err != nil || state.TableHandle != 0 || len(state.Forward.Rules) != 0 {
		return state, errors.Join(errors.New("owned WireGuard rules remain; complete ordinary removal before archival"), err)
	}
	return state, nil
}
func (h wireGuardLineageHost) observe(ctx context.Context) (plan WireGuardLineageRetirementPlan, err error) {
	if err = h.validate(ctx); err != nil {
		return
	}
	plan = WireGuardLineageRetirementPlan{Schema: wireGuardLineagePlanSchema, RuntimeActivationPending: true}
	plan.Lineage, err = h.inspectFiles(h.legacy.filesystemRoot, h.legacy.expectedUID, h.legacy.expectedGID)
	if err != nil {
		return
	}
	switch plan.Lineage.State {
	case "ready", "pending", "complete":
	default:
		return plan, errors.New("no complete policy lineage is eligible for archival")
	}
	if (plan.Lineage.ServiceManager == "openrc") != h.legacy.isAlpine() || plan.Lineage.ServiceManager != "openrc" && plan.Lineage.ServiceManager != "systemd" {
		return plan, errors.New("retained lineage belongs to another native service manager")
	}
	plan.Service, err = h.inspectService(ctx, plan.Lineage.ServiceManager)
	if err != nil {
		return
	}
	if err = h.noInterface(ctx); err != nil {
		return
	}
	plan.OriginalRuntime, err = h.runtime(ctx, plan.Lineage.Source)
	if err != nil {
		return
	}
	plan.SuccessorRuntime, err = h.runtime(ctx, plan.Lineage.Target)
	if err != nil {
		return
	}
	plan.State, plan.SafeToApply = plan.Lineage.State, true
	return plan, errors.Join(ctx.Err(), h.lifecycle(ctx))
}
func (h wireGuardLineageHost) inspect(ctx context.Context) (WireGuardLineageRetirementPlan, error) {
	first, err := h.observe(ctx)
	if err != nil {
		return first, err
	}
	second, err := h.observe(ctx)
	if err != nil || !reflect.DeepEqual(first, second) {
		return WireGuardLineageRetirementPlan{}, errors.Join(errors.New("lineage archival review changed during observation"), err)
	}
	return second, nil
}
func WireGuardLineageRetirementSHA256(plan WireGuardLineageRetirementPlan) (string, error) {
	if plan.Schema != wireGuardLineagePlanSchema || !plan.RuntimeActivationPending || plan.State != plan.Lineage.State {
		return "", errors.New("invalid lineage archival review")
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	return retirementDigest(raw), nil
}
func InspectWireGuardLineageRetirement(ctx context.Context) (WireGuardLineageRetirementPlan, error) {
	if ctx == nil {
		return WireGuardLineageRetirementPlan{}, errors.New("missing archival context")
	}
	bounded, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	return productionWireGuardLineageHost().inspect(bounded)
}
func ApplyWireGuardLineageRetirement(ctx context.Context, approved string) (WireGuardLineageRetirementPlan, error) {
	if ctx == nil {
		return WireGuardLineageRetirementPlan{}, errors.New("missing archival context")
	}
	bounded, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	return productionWireGuardLineageHost().apply(bounded, approved)
}
func (h wireGuardLineageHost) apply(ctx context.Context, approved string) (result WireGuardLineageRetirementPlan, err error) {
	if !wireGuardOwnershipTokenName.MatchString(approved) {
		return result, errors.New("lineage archival requires the exact reviewed SHA-256")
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
	digest, err := WireGuardLineageRetirementSHA256(plan)
	if err != nil || digest != approved || !plan.SafeToApply {
		return result, errors.Join(errors.New("lineage archival approval is stale"), err)
	}
	service, err := h.acquireService(ctx, plan.Service)
	if err != nil {
		return result, err
	}
	if service == nil {
		return result, errors.New("lineage manager custody is unavailable")
	}
	defer func() { err = errors.Join(err, service.Close()) }()
	check := func() error {
		if err := errors.Join(ctx.Err(), h.lifecycle(ctx), service.Revalidate(ctx), h.noInterface(ctx)); err != nil {
			return err
		}
		original, err := h.runtime(ctx, plan.Lineage.Source)
		if err != nil || !reflect.DeepEqual(original, plan.OriginalRuntime) {
			return errors.Join(errors.New("original runtime or administrator chain changed during archival"), err)
		}
		successor, err := h.runtime(ctx, plan.Lineage.Target)
		if err != nil || !reflect.DeepEqual(successor, plan.SuccessorRuntime) {
			return errors.Join(errors.New("successor runtime or administrator chain changed during archival"), err)
		}
		return nil
	}
	if err = check(); err != nil {
		return
	}
	root, uid, gid := h.legacy.filesystemRoot, h.legacy.expectedUID, h.legacy.expectedGID
	current := plan.Lineage
	if plan.State == "ready" {
		current, err = h.begin(root, current, approved, uid, gid, check)
		if err != nil {
			return
		}
	}
	// The reviewed plan already lists every inert archive move. Continue those
	// bounded file phases under the same retained host authority, without a
	// separate human approval for each rename. An interrupted new invocation
	// still requires a fresh exact review of its observed phase.
	for phase := 0; phase < 128; phase++ {
		if current.GraphSHA256 != plan.Lineage.GraphSHA256 || current.Generation != plan.Lineage.Generation || current.Source != plan.Lineage.Source || current.Target != plan.Lineage.Target || current.ServiceManager != plan.Lineage.ServiceManager {
			return result, errors.New("lineage archival graph changed during its approved transaction")
		}
		if err = check(); err != nil {
			return
		}
		completedBefore := current.State == "complete"
		current, err = h.resume(root, current, uid, gid, check)
		if err != nil {
			return
		}
		if err = check(); err != nil {
			return
		}
		if completedBefore || current.State == "complete" {
			return h.inspect(ctx)
		}
	}
	return result, errors.New("lineage archival exceeded its bounded phase count; preserve evidence and review continuation")
}
