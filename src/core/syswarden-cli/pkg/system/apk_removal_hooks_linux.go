//go:build linux

package system

import (
	"context"
	"errors"
	"path/filepath"
)

const apkRemovalGateName = "00-syswarden-removal-v1"

// Capture an already independently bound gate and only the recognized recovery
// hook. This does not publish a gate or authenticate the helper it launches.
// APK 3.0.8 sorts the merged etc/lib hook names before execution. Refusing every
// other entry establishes this gate's first position for that implementation;
// names alone never authorize replacing or executing an administrator hook.
func captureAPKRemovalHooks(ctx context.Context, host string, gate *apkTransitionHostEntry) (*apkNativeHookProposal, error) {
	if ctx == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host || gate == nil || gate.Absent || gate.LinkTarget != "" || gate.Path != apkTransitionGateDirectory+"/"+apkRemovalGateName {
		return nil, errors.New("APK removal hooks require the independently bound first gate")
	}
	proposal, err := captureAPKNativeHooksWithNamedGate(ctx, host, gate, nil, apkRemovalGateName)
	if err != nil {
		return nil, err
	}
	for _, entry := range proposal.Entries {
		if entry.Path == gate.Path && !entry.Absent {
			return proposal, nil
		}
	}
	return nil, errors.New("APK removal first gate is absent")
}
