//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"syswarden-cli/pkg/wireguardstate"
)

// WireGuardLineageHost describes an inactive manager after owned removal.
// It grants no ownership of retained files and no runtime activation authority.
// The caller must independently verify the complete lineage transaction graph.
type WireGuardLineageHost struct {
	Schema        string `json:"schema"`
	Manager       string `json:"manager"`
	SHA256        string `json:"sha256"`
	ExistingMutex bool   `json:"existing_mutex"`
}

// Only the dedicated archival observer excludes this inert fixed namespace.
// Its caller verifies every capsule through the lineage filesystem engine.
func systemdPolicyIgnoredMember(host systemdPolicyHost, name string) bool {
	return systemdPolicyOwnedFenceName(name) || host.lineage && name == wireguardstate.LineageRetirementArchiveDirectoryName
}

func inspectSystemdPolicyFenceForHost(host systemdPolicyHost) (wireguardstate.SystemdPolicyFenceSnapshot, error) {
	if !host.lineage {
		return wireguardstate.InspectSystemdPolicyFence(host.files.root, host.files.uid, host.files.gid)
	}
	root, err := os.OpenRoot(host.files.root)
	if err != nil {
		return wireguardstate.SystemdPolicyFenceSnapshot{}, err
	}
	defer root.Close()
	reader := nativeOpenRCRead{host: host.files, root: root, proofs: map[string]nativeOpenRCProof{}}
	if err := reader.absent(strings.TrimPrefix(wireguardstate.SystemdPolicyFencePath, "/")); err != nil {
		return wireguardstate.SystemdPolicyFenceSnapshot{}, errors.New("active WireGuard service mask must be absent before lineage archival")
	}
	return wireguardstate.SystemdPolicyFenceSnapshot{State: "absent"}, nil
}

func productionLineageSystemdHost() systemdPolicyHost {
	host := productionSystemdPolicyHost()
	host.lineage = true
	host.attest = func() error {
		return attestOfflineSystemdWireGuardDefinition(productionFirewallRemovalPreparationHost())
	}
	return host
}

func observeLineageSystemdHost(ctx context.Context, host systemdPolicyHost) (systemdPolicyObservation, error) {
	if !host.lineage {
		return systemdPolicyObservation{}, errors.New("missing lineage service observation mode")
	}
	observed, err := inspectSystemdPolicyHost(ctx, host)
	if err != nil {
		return observed, err
	}
	if observed.view.MaskAcknowledged || observed.view.ManagerReloadRequired || observed.properties["LoadState"] != "loaded" || observed.properties["UnitFileState"] != "disabled" {
		return systemdPolicyObservation{}, errors.New("WireGuard manager must acknowledge the unmasked disabled vendor service before archival")
	}
	return observed, nil
}

func lineageOpenRCMarker(host nativeOpenRCObserver) (marker os.FileInfo, result error) {
	root, err := os.OpenRoot(host.root)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	reader := nativeOpenRCRead{host: host, root: root, proofs: map[string]nativeOpenRCProof{}}
	marker, parent, err := reader.entry(openRCWireGuardMutexDirectory + "/" + ownedOpenRCWireGuardService)
	if parent != nil {
		defer func() { result = errors.Join(result, parent.Close()) }()
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	st, ok := marker.Sys().(*syscall.Stat_t)
	if !ok || !marker.Mode().IsRegular() || marker.Mode().Perm() != 0600 || marker.Size() != 0 || st.Uid != host.uid || st.Gid != host.gid || st.Nlink != 1 {
		return nil, errors.New("unreviewed OpenRC exclusive marker blocks lineage archival")
	}
	return marker, nil
}

func observeLineageOpenRCHost(ctx context.Context, host nativeOpenRCObserver, mutex *openRCWireGuardMutex) (WireGuardLineageHost, map[string]nativeOpenRCProof, os.FileInfo, error) {
	var view WireGuardLineageHost
	if ctx == nil {
		return view, nil, nil, errors.New("missing lineage service context")
	}
	if err := ctx.Err(); err != nil {
		return view, nil, nil, err
	}
	marker, err := lineageOpenRCMarker(host)
	if err != nil {
		return view, nil, nil, err
	}
	first, err := captureInactiveOpenRCWireGuardView(host, mutex, nil, marker, true, true)
	if err != nil {
		return view, nil, nil, err
	}
	second, err := captureInactiveOpenRCWireGuardView(host, mutex, nil, marker, true, true)
	if err != nil || !sameNativeOpenRCProofs(first, second) {
		return view, nil, nil, errors.Join(errors.New("OpenRC manager changed during lineage review"), err)
	}
	stable := openRCPolicyStableInputs(second)
	digest, err := openRCPolicyProofDigest(stable)
	if err != nil {
		return view, nil, nil, err
	}
	return WireGuardLineageHost{Schema: "syswarden-wireguard-lineage-host-v1", Manager: "openrc", SHA256: digest, ExistingMutex: marker != nil}, stable, marker, ctx.Err()
}

func InspectWireGuardLineageHost(ctx context.Context, manager string) (WireGuardLineageHost, error) {
	switch manager {
	case "systemd":
		if err := systemdPolicyEnvironment(); err != nil {
			return WireGuardLineageHost{}, err
		}
		observed, err := observeLineageSystemdHost(ctx, productionLineageSystemdHost())
		if err != nil {
			return WireGuardLineageHost{}, err
		}
		return WireGuardLineageHost{Schema: "syswarden-wireguard-lineage-host-v1", Manager: manager, SHA256: observed.view.SHA256}, nil
	case "openrc":
		if err := nativeOpenRCEnvironment(); err != nil {
			return WireGuardLineageHost{}, err
		}
		view, _, _, err := observeLineageOpenRCHost(ctx, nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, nil)
		return view, err
	default:
		return WireGuardLineageHost{}, errors.New("unsupported lineage service manager")
	}
}

// The native OpenRC mutex excludes its service dispatcher. systemd custody is
// a repeated exact observation, not an assertion of a global manager lock.
// No service command is executed by either archival guard.
type WireGuardLineageGuard struct {
	manager    string
	systemd    systemdPolicyHost
	openrc     nativeOpenRCObserver
	inputs     map[string]nativeOpenRCProof
	properties map[string]string
	lookup     []string
	mutex      *openRCWireGuardMutex
	closed     bool
}

func AcquireWireGuardLineageGuard(ctx context.Context, expected WireGuardLineageHost) (guard *WireGuardLineageGuard, err error) {
	if expected.Schema != "syswarden-wireguard-lineage-host-v1" || !validSHA256(expected.SHA256) {
		return nil, errors.New("invalid lineage manager review")
	}
	guard = &WireGuardLineageGuard{manager: expected.Manager}
	defer func() {
		if err != nil {
			err = errors.Join(err, guard.Close())
			guard = nil
		}
	}()
	switch expected.Manager {
	case "systemd":
		if err = systemdPolicyEnvironment(); err != nil {
			return guard, err
		}
		guard.systemd = productionLineageSystemdHost()
		var observed systemdPolicyObservation
		observed, err = observeLineageSystemdHost(ctx, guard.systemd)
		if err != nil {
			return guard, err
		}
		if expected.ExistingMutex || observed.view.SHA256 != expected.SHA256 {
			return guard, errors.New("lineage systemd review changed")
		}
		guard.inputs, guard.properties, guard.lookup = observed.inputs, observed.properties, observed.lookup
	case "openrc":
		if err = nativeOpenRCEnvironment(); err != nil {
			return guard, err
		}
		guard.openrc = nativeOpenRCObserver{root: "/", uid: 0, gid: 0}
		var view WireGuardLineageHost
		var marker os.FileInfo
		view, guard.inputs, marker, err = observeLineageOpenRCHost(ctx, guard.openrc, nil)
		if err != nil {
			return guard, err
		}
		if view != expected {
			return guard, errors.New("lineage OpenRC review changed")
		}
		guard.mutex, err = acquireOpenRCWireGuardMutexAt(ctx, guard.openrc, marker)
		if err != nil {
			return guard, err
		}
	default:
		return guard, errors.New("unsupported lineage manager")
	}
	return guard, guard.Revalidate(ctx)
}
func (g *WireGuardLineageGuard) Revalidate(ctx context.Context) error {
	if g == nil || g.closed || ctx == nil {
		return errors.New("lineage service custody is unavailable")
	}
	switch g.manager {
	case "systemd":
		observed, err := observeLineageSystemdHost(ctx, g.systemd)
		if err != nil {
			return err
		}
		if err := sameSystemdPolicyActivity(g.properties, observed.properties, g.lookup, observed.lookup); err != nil {
			return err
		}
		if !sameNativeOpenRCProofs(g.inputs, observed.inputs) {
			return errors.New("systemd lineage manager inputs changed")
		}
	case "openrc":
		if g.mutex == nil {
			return errors.New("lineage OpenRC mutex is absent")
		}
		if err := g.mutex.Revalidate(ctx); err != nil {
			return err
		}
		_, current, _, err := observeLineageOpenRCHost(ctx, g.openrc, g.mutex)
		if err != nil {
			return err
		}
		if !sameNativeOpenRCProofs(g.inputs, current) {
			return errors.New("OpenRC lineage manager inputs changed")
		}
		if err := g.mutex.Revalidate(ctx); err != nil {
			return err
		}
	default:
		return errors.New("unsupported lineage manager")
	}
	return ctx.Err()
}
func (g *WireGuardLineageGuard) Close() error {
	if g == nil || g.closed {
		return nil
	}
	g.closed = true
	if g.mutex != nil {
		return g.mutex.Close()
	}
	return nil
}
