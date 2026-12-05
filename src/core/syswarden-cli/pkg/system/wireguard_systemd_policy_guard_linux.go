//go:build linux

package system

import (
	"context"
	"errors"
	"os/exec"
	"reflect"
	"syswarden-cli/pkg/wireguardstate"
)

// SystemdWireGuardPolicyGuard pins reviewed manager inputs. Its masked mode
// admits native effects only while the exact persistent mask is acknowledged.
// The independent caller-owned product mutation lock remains mandatory.
type SystemdWireGuardPolicyGuard struct {
	host        systemdPolicyHost
	inputs      map[string]nativeOpenRCProof
	properties  map[string]string
	lookup      []string
	source      wireguardstate.OwnedPolicySnapshot
	approval    string
	intent      *wireguardstate.Artifact
	requireMask bool
	closed      bool
}

func AcquireSystemdWireGuardPolicyGuard(ctx context.Context, expected SystemdWireGuardPolicyHost, source wireguardstate.OwnedPolicySnapshot, approval string, requireMask bool) (*SystemdWireGuardPolicyGuard, error) {
	if err := systemdPolicyEnvironment(); err != nil {
		return nil, err
	}
	return acquireSystemdPolicyGuard(ctx, productionSystemdPolicyHost(), expected, source, approval, requireMask)
}
func acquireSystemdPolicyGuard(ctx context.Context, host systemdPolicyHost, expected SystemdWireGuardPolicyHost, source wireguardstate.OwnedPolicySnapshot, approval string, requireMask bool) (*SystemdWireGuardPolicyGuard, error) {
	if !validSHA256(approval) {
		return nil, errors.New("systemd policy guard requires exact approval")
	}
	observed, err := inspectSystemdPolicyHost(ctx, host)
	if err != nil {
		return nil, err
	}
	if observed.view != expected || requireMask && !observed.view.MaskAcknowledged {
		return nil, errors.New("systemd policy observation changed or native mask is unacknowledged")
	}
	guard := &SystemdWireGuardPolicyGuard{host: host, inputs: observed.inputs, properties: observed.properties, lookup: observed.lookup, source: source, approval: approval, requireMask: requireMask}
	if err := guard.Revalidate(ctx); err != nil {
		return nil, err
	}
	return guard, nil
}
func (g *SystemdWireGuardPolicyGuard) Revalidate(ctx context.Context) error {
	if g == nil || g.closed || ctx == nil {
		return errors.New("systemd policy guard is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fence, err := wireguardstate.InspectSystemdPolicyFence(g.host.files.root, g.host.files.uid, g.host.files.gid)
	if err != nil {
		return err
	}
	if fence.Intent != nil {
		if !fence.BindsOwnedPolicy(g.source, g.approval) {
			return errors.New("systemd policy fence does not bind its approved source")
		}
		if g.intent != nil && !reflect.DeepEqual(*g.intent, *fence.Intent) {
			return errors.New("systemd policy fence intent changed")
		}
		if g.intent == nil {
			image := *fence.Intent
			g.intent = &image
		}
	} else if g.intent != nil {
		return errors.New("systemd policy fence intent disappeared")
	}
	observed, err := observeSystemdPolicyHost(ctx, g.host)
	if err != nil {
		return err
	}
	if err := sameSystemdPolicyActivity(g.properties, observed.properties, g.lookup, observed.lookup); err != nil {
		return err
	}
	if !sameNativeOpenRCProofs(g.inputs, observed.inputs) {
		return errors.New("systemd policy manager inputs changed")
	}
	if g.requireMask {
		if fence.Published {
			if !observed.view.MaskAcknowledged {
				return errors.New("native systemd start exclusion was lost")
			}
		} else {
			// Only an already committed exact v2 pair permits retiring the mask. This
			// does not authorize activation, and every observation still requires no
			// active process, job or enabled dependency. Runtime absence is separate.
			transition, err := wireguardstate.InspectPolicyTransition(g.host.files.root, g.host.files.uid, g.host.files.gid)
			if err != nil || fence.Retained == nil || !transition.FilesCommitted {
				return errors.Join(errors.New("systemd fence retirement precedes exact policy commitment"), err)
			}
			original, err := transition.OriginalPolicy()
			if err != nil || !reflect.DeepEqual(original, g.source) {
				return errors.Join(errors.New("systemd fence retirement lost original policy custody"), err)
			}
		}
	}
	return ctx.Err()
}
func (g *SystemdWireGuardPolicyGuard) Close() error {
	if g != nil {
		g.closed = true
	}
	return nil
}

// ReloadSystemdWireGuardPolicyManager is an explicit approved host effect.
// It never starts, stops or resets a service. A caller must return a fresh
// review after establishing a mask instead of reusing pre-reload approval for
// native runtime retirement. Failed or interrupted reload remains recoverable.
func ReloadSystemdWireGuardPolicyManager(ctx context.Context, before, after func() error) error {
	if ctx == nil || before == nil || after == nil {
		return errors.New("manager reload requires retained approved policy custody")
	}
	if err := systemdPolicyEnvironment(); err != nil {
		return err
	}
	return reloadSystemdPolicyManager(ctx, before, after, func(ctx context.Context) error {
		if err := validateResolvedFirewallExecutable("/usr/bin/systemctl"); err != nil {
			return err
		}
		cmd := exec.Command("/usr/bin/systemctl", "--no-pager", "daemon-reload")
		cmd.Dir = "/"
		cmd.Env = []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
		output := qualificationBoundedBuffer{limit: 64 << 10}
		cmd.Stdout = &output
		cmd.Stderr = &output
		err := runQualificationProcessGroup(ctx, cmd)
		if output.overflow || len(output.Bytes()) != 0 {
			return errors.Join(errors.New("manager reload emitted unexpected output"), err)
		}
		return err
	})
}
func reloadSystemdPolicyManager(ctx context.Context, before, after func() error, reload func(context.Context) error) error {
	if ctx == nil || before == nil || after == nil || reload == nil {
		return errors.New("manager reload dependencies are absent")
	}
	if err := errors.Join(ctx.Err(), before()); err != nil {
		return err
	}
	if err := reload(ctx); err != nil {
		return err
	}
	return errors.Join(ctx.Err(), after())
}

// Being inactive again does not erase a start/stop between review and effects.
// Manager reload acknowledgement is separately approved and never updates this
// guard's retained activity epoch or lookup ordering in place.
func sameSystemdPolicyActivity(before, after map[string]string, oldPaths, newPaths []string) error {
	if len(oldPaths) == 0 || !reflect.DeepEqual(oldPaths, newPaths) {
		return errors.New("systemd unit lookup order changed")
	}
	for _, key := range []string{"InvocationID", "ActiveEnterTimestampMonotonic", "ActiveExitTimestampMonotonic", "InactiveEnterTimestampMonotonic", "InactiveExitTimestampMonotonic"} {
		old, exists := before[key]
		current, found := after[key]
		if !exists || !found || old != current {
			return errors.New("systemd WireGuard activity changed during the approved phase")
		}
	}
	return nil
}
