//go:build linux

package system

import (
	"context"
	"crypto/sha1" // #nosec G505 -- APK v2 Q1 ownership records require SHA-1 compatibility
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"syswarden-cli/pkg/wireguardstate"
)

const ownedOpenRCWireGuardService = "wg-quick.wg-syswarden"

// InspectInactiveOpenRCWireGuard observes the fixed service without invoking
// OpenRC or sourcing administrator shell. Success is a stable inactive and
// disabled observation, not a service-start fence or permission to mutate.
func InspectInactiveOpenRCWireGuard() error {
	if err := nativeOpenRCEnvironment(); err != nil {
		return err
	}
	return inspectInactiveOpenRCWireGuard(nativeOpenRCObserver{root: "/", uid: 0, gid: 0})
}

func inspectInactiveOpenRCWireGuard(host nativeOpenRCObserver) error {
	first, err := captureInactiveOpenRCWireGuard(host)
	if err != nil {
		return err
	}
	second, err := captureInactiveOpenRCWireGuard(host)
	if err != nil {
		return err
	}
	if !sameNativeOpenRCProofs(first, second) {
		return errors.New("OpenRC WireGuard evidence changed during observation")
	}
	return nil
}

func captureInactiveOpenRCWireGuard(host nativeOpenRCObserver) (map[string]nativeOpenRCProof, error) {
	return captureInactiveOpenRCWireGuardWithMutex(host, nil)
}

// The optional native mutex changes only the expected exclusive marker. It
// establishes no persistent fence and grants no configuration-change authority.
func captureInactiveOpenRCWireGuardWithMutex(host nativeOpenRCObserver, mutex *openRCWireGuardMutex) (map[string]nativeOpenRCProof, error) {
	return captureInactiveOpenRCWireGuardWithFence(host, mutex, nil)
}

// A published product fence is the only permitted instance override. Its
// durable original inode and intent are independently checked before and after
// observation. A supplied snapshot alone cannot claim an administrator file.
func captureInactiveOpenRCWireGuardWithFence(host nativeOpenRCObserver, mutex *openRCWireGuardMutex, fence *wireguardstate.OpenRCPolicyFenceSnapshot) (proofs map[string]nativeOpenRCProof, result error) {
	return captureInactiveOpenRCWireGuardPolicyView(host, mutex, fence, nil, false)
}

// Inspection can bind an existing exact native mutex inode without claiming to
// hold it. Only acquisition of the real flock permits later host mutations.
func captureInactiveOpenRCWireGuardPolicyView(host nativeOpenRCObserver, mutex *openRCWireGuardMutex, fence *wireguardstate.OpenRCPolicyFenceSnapshot, observedMutex os.FileInfo, inspection bool) (proofs map[string]nativeOpenRCProof, result error) {
	return captureInactiveOpenRCWireGuardView(host, mutex, fence, observedMutex, inspection, false)
}

func captureInactiveOpenRCWireGuardView(host nativeOpenRCObserver, mutex *openRCWireGuardMutex, fence *wireguardstate.OpenRCPolicyFenceSnapshot, observedMutex os.FileInfo, inspection, lineage bool) (proofs map[string]nativeOpenRCProof, result error) {
	if fence != nil {
		if (!inspection && mutex == nil) || !fence.Published || fence.Retired {
			return nil, errors.New("OpenRC fenced observation requires a live native mutex and published fence")
		}
		verify := func() error {
			current, err := wireguardstate.InspectOpenRCPolicyFence(host.root, host.uid, host.gid)
			if err != nil || !reflect.DeepEqual(current, *fence) {
				return errors.Join(errors.New("OpenRC published fence changed during service observation"), err)
			}
			return nil
		}
		if err := verify(); err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, verify()) }()
	}
	if mutex != nil {
		if mutex.host != host {
			return nil, errors.New("OpenRC WireGuard mutex belongs to another observation root")
		}
		if err := mutex.Revalidate(context.Background()); err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, mutex.Revalidate(context.Background())) }()
	}
	root, err := os.OpenRoot(host.root)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	r := &nativeOpenRCRead{host: host, root: root, proofs: make(map[string]nativeOpenRCProof)}
	info, err := root.Stat(".")
	if err != nil || !r.trusted(info, true, false) {
		return nil, errors.New("unsafe OpenRC WireGuard observation root")
	}
	r.proofs["/"] = nativeOpenRCProof{identity: info}
	if err := r.configuration(); err != nil {
		return nil, err
	}
	// A configuration override can change start, stop, dependencies or provider
	// paths. Do not execute it or infer an inactive service from its filename.
	entries, err := r.entries("etc/conf.d")
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if fence != nil && entry.Name() == ownedOpenRCWireGuardService {
			wire, err := r.file("etc/conf.d/"+ownedOpenRCWireGuardService, 1024)
			if err != nil || string(wire) != wireguardstate.OpenRCPolicyFenceContent {
				return nil, errors.Join(errors.New("OpenRC fence content differs from the exact product guard"), err)
			}
			continue
		}
		if entry.Name() == "wg-quick" || entry.Name() == ownedOpenRCWireGuardService || strings.HasPrefix(entry.Name(), ownedOpenRCWireGuardService+".") {
			return nil, errors.New("OpenRC WireGuard configuration override requires administrator review")
		}
	}
	for _, name := range []string{"rc.starting", "rc.stopping", "openrc-run.sh"} {
		if err := r.absent("run/openrc/" + name); err != nil {
			return nil, err
		}
	}
	level, err := r.file("run/openrc/softlevel", 64)
	name := strings.TrimSuffix(string(level), "\n")
	if err != nil || name == "" || name == "shutdown" || name == "reboot" || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != "" {
		return nil, errors.New("OpenRC WireGuard requires a stable supported runlevel")
	}
	database, err := r.file("lib/apk/db/installed", maximumAPKInstalledDatabaseSize)
	if err != nil {
		return nil, err
	}
	if inspection || mutex != nil {
		if err := attestOpenRCPolicyEngine(r, database); err != nil {
			return nil, err
		}
	}
	expected, err := apkOpenRCWireGuardChecksum(database)
	if err != nil {
		return nil, err
	}
	definition, err := r.file("etc/init.d/wg-quick", maximumOpenRCWireGuardSize)
	if err != nil {
		return nil, err
	}
	actual := sha1.Sum(definition) // #nosec G401 -- compare with the APK v2 Q1 ownership record
	if actual != expected || r.proofs["etc/init.d/wg-quick"].identity.Mode().Perm() != 0755 {
		return nil, errors.New("OpenRC WireGuard provider differs from its package ownership record")
	}
	if lineage {
		if err := r.absent("etc/init.d/" + ownedOpenRCWireGuardService); err != nil {
			return nil, errors.New("owned OpenRC provider link must be removed before lineage archival")
		}
	} else {
		linked, err := r.link("etc/init.d/"+ownedOpenRCWireGuardService, "/etc/init.d/wg-quick")
		if err != nil || !linked {
			return nil, errors.Join(errors.New("OpenRC WireGuard requires the exact installed provider link"), err)
		}
	}
	for _, marker := range []string{"started", "stopped", "starting", "stopping", "inactive", "wasinactive", "failed", "crashed", "hotplugged", "exclusive", "daemons", "options"} {
		if marker == "exclusive" && (mutex != nil || inspection && observedMutex != nil) {
			expected := observedMutex
			if mutex != nil {
				expected = mutex.identity
			}
			name := openRCWireGuardMutexDirectory + "/" + ownedOpenRCWireGuardService
			wire, err := r.file(name, 1)
			if err != nil || len(wire) != 0 || !sameWireGuardDefinitionIdentity(expected, r.proofs[name].identity) {
				return nil, errors.Join(errors.New("OpenRC WireGuard exclusive marker differs from retained mutex"), err)
			}
			continue
		}
		if err := r.absent("run/openrc/" + marker + "/" + ownedOpenRCWireGuardService); err != nil {
			return nil, err
		}
	}
	scheduled, err := r.entries("run/openrc/scheduled")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, dependency := range scheduled {
		if !dependency.IsDir() || strings.HasPrefix(dependency.Name(), ".") {
			return nil, errors.New("ambiguous OpenRC scheduling directory")
		}
		if err := r.absent("run/openrc/scheduled/" + dependency.Name() + "/" + ownedOpenRCWireGuardService); err != nil {
			return nil, err
		}
	}
	levels, err := r.entries("etc/runlevels")
	if err != nil {
		return nil, err
	}
	currentRunlevelPresent := false
	for _, level := range levels {
		if !level.IsDir() || strings.HasPrefix(level.Name(), ".") || strings.Trim(level.Name(), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != "" {
			return nil, errors.New("OpenRC runlevel aliases require administrator review")
		}
		currentRunlevelPresent = currentRunlevelPresent || level.Name() == name
		if err := r.absent("etc/conf.d/wg-quick." + level.Name()); err != nil {
			return nil, errors.New("OpenRC WireGuard family runlevel override requires administrator review")
		}
		if err := r.absent("etc/runlevels/" + level.Name() + "/" + ownedOpenRCWireGuardService); err != nil {
			return nil, fmt.Errorf("OpenRC WireGuard remains enabled or ambiguous: %w", err)
		}
	}
	if !currentRunlevelPresent {
		return nil, errors.New("OpenRC current runlevel has no protected definition directory")
	}
	for _, extra := range []string{"usr/local/etc/init.d/" + ownedOpenRCWireGuardService, "usr/local/etc/init.d/wg-quick"} {
		if err := r.absent(extra); err != nil {
			return nil, err
		}
	}
	return r.proofs, nil
}
