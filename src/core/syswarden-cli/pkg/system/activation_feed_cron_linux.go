//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"

	"syswarden-cli/pkg/cronstate"
)

// Exact approved reloads need only the selected scheduling readiness. Observing
// product services here would reject their own nested OpenRC loader while the
// firewall service is starting. This path grants no service mutation authority.
func observeActivationFeedCron(ctx context.Context, backend string, ha bool) (cronstate.Inspection, error) {
	provider, revalidate, err := captureActivationSchedulingProvider(ctx, backend)
	if err != nil {
		return cronstate.Inspection{}, err
	}
	inspection, _, err := preflightActivationCron(ctx, provider, ha, revalidate)
	return inspection, err
}

func captureActivationSchedulingProvider(ctx context.Context, backend string) (CronDProviderEvidence, func() error, error) {
	if ctx == nil {
		return CronDProviderEvidence{}, nil, errors.New("activation cron context is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return CronDProviderEvidence{}, nil, err
	}
	var provider CronDProviderEvidence
	var revalidate func() error
	if IsAlpine() {
		observed, err := observeActivationCronieProvider(ctx, backend, nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, observeActivationCronie)
		if err != nil {
			return CronDProviderEvidence{}, nil, err
		}
		provider = observed.Scheduler
		revalidate = func() error {
			confirmed, err := observeActivationCronieProvider(ctx, backend, nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, observeActivationCronie)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(observed, confirmed) {
				return errors.New("OpenRC cron provider changed during scheduling inspection")
			}
			return nil
		}
	} else {
		observed, proof, err := activationSystemdCronProvider()
		if err != nil {
			return CronDProviderEvidence{}, nil, err
		}
		provider = observed
		revalidate = func() error {
			confirmed, digest, err := activationSystemdCronProvider()
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(observed, confirmed) || digest != proof {
				return errors.New("systemd cron provider changed during scheduling inspection")
			}
			return nil
		}
	}
	return provider, revalidate, nil
}

// Every observed path is fixed under the supplied root. No process environment,
// OpenRC command, shell script or product service observation selects that root.
// The observed Cronie process must execute the installed package inode with its
// exact supported arguments. This is evidence for a read-only cron check only.
func observeActivationCronieProvider(ctx context.Context, backend string, host nativeOpenRCObserver, process nativeOpenRCCoreObserver) (activationOpenRCState, error) {
	if ctx == nil || process == nil {
		return activationOpenRCState{}, errors.New("activation cron provider observation is unavailable")
	}
	first, proofs, err := captureActivationCronieProvider(ctx, backend, host, process)
	if err != nil {
		return activationOpenRCState{}, err
	}
	second, confirmed, err := captureActivationCronieProvider(ctx, backend, host, process)
	if err != nil {
		return activationOpenRCState{}, err
	}
	if !reflect.DeepEqual(first, second) || !sameNativeOpenRCProofs(proofs, confirmed) {
		return activationOpenRCState{}, errors.New("OpenRC cron provider changed during inspection")
	}
	second.ProofSHA256, err = activationOpenRCProofDigest(confirmed)
	return second, errors.Join(err, ctx.Err())
}

func captureActivationCronieProvider(ctx context.Context, backend string, host nativeOpenRCObserver, process nativeOpenRCCoreObserver) (_ activationOpenRCState, _ map[string]nativeOpenRCProof, result error) {
	var state activationOpenRCState
	if err := ctx.Err(); err != nil {
		return state, nil, err
	}
	root, err := os.OpenRoot(host.root)
	if err != nil {
		return state, nil, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	r := &nativeOpenRCRead{host: host, root: root, proofs: make(map[string]nativeOpenRCProof)}
	info, err := root.Stat(".")
	if err != nil || !r.trusted(info, true, false) {
		return state, nil, errors.New("unsafe OpenRC cron observation root")
	}
	r.proofs["/"] = nativeOpenRCProof{identity: info}
	levels, err := r.entries("etc/runlevels")
	if err != nil {
		return state, nil, err
	}
	for _, level := range levels {
		if !level.IsDir() || strings.HasPrefix(level.Name(), ".") || strings.Trim(level.Name(), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != "" {
			return state, nil, errors.New("OpenRC cron runlevel aliases require administrator review")
		}
	}
	for _, name := range []string{"dcron"} {
		other, err := r.service(name, levels)
		if err != nil {
			return state, nil, err
		}
		if other.load != "not-found" || other.active != "inactive" || other.enabled != "disabled" {
			return state, nil, fmt.Errorf("OpenRC cron inspection requires separate review of service %s", name)
		}
	}
	// The backend comes from the exact approved TOML, never from the OpenRC
	// environment. Reuse the full observer's stock provenance and inactivity
	// proof without classifying the product service that is invoking reload.
	if backend == "keep" {
		dormant, err := activationOpenRCDormantCron(r, backend, levels)
		if err != nil {
			return state, nil, err
		}
		state.Services = append(state.Services, dormant...)
	} else {
		other, err := r.service("crond", levels)
		if err != nil {
			return state, nil, err
		}
		if other.load != "not-found" || other.active != "inactive" || other.enabled != "disabled" {
			return state, nil, errors.New("OpenRC cron inspection requires separate review of service crond")
		}
	}
	if err := activationOpenRCOverrides(r, "cronie"); err != nil {
		return state, nil, err
	}
	cron, err := r.service("cronie", levels)
	if err != nil {
		return state, nil, err
	}
	if !activationOpenRCHashAllowed(r.proofs["etc/init.d/cronie"].content, []string{activationCronieDefinitionSHA256}) || cron.active != "unknown" || cron.runlevels != "default" {
		return state, nil, errors.New("Cronie requires the supported started service in the default runlevel only")
	}
	versions, err := activationOpenRCPackageFiles(r, map[string]string{"usr/sbin/crond": "cronie", "etc/init.d/cronie": "cronie-openrc"})
	if err != nil {
		return state, nil, err
	}
	if versions["cronie"] == "" || versions["cronie"] != versions["cronie-openrc"] {
		return state, nil, errors.New("Cronie daemon and service provenance disagree")
	}
	if err := activationCronieBookkeeping(r); err != nil {
		return state, nil, err
	}
	identity, err := process(r)
	if err != nil || identity == "" {
		return state, nil, errors.Join(errors.New("Cronie live process observation failed"), err)
	}
	if r.proofs["run/crond.pid"].identity != nil && r.proofs["cronie-daemon-pid-lock"].content == "" {
		return state, nil, errors.New("Cronie daemon pidfile lacks live descriptor and lock evidence")
	}
	r.proofs["cronie-process"] = nativeOpenRCProof{content: identity}
	state.Scheduler = CronDProviderEvidence{Mode: CronDProviderRuntime, Manager: "openrc", Unit: "cronie", Daemon: "/usr/sbin/crond", Fragment: "/etc/init.d/cronie", Packages: []string{"cronie", "cronie-openrc"}, DefaultRunlevel: true}
	return state, r.proofs, ctx.Err()
}
