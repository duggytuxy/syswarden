//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func unregisteredLauncherOperator(ctx context.Context) (map[string]string, error) {
	if ctx == nil || os.Geteuid() != 0 || os.Getuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 || runtime.GOARCH != "amd64" || !IsAlpine() {
		return nil, errors.New("unregistered launcher recovery requires root on Linux AMD64 Alpine")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := PreflightStandaloneUninstall(); err != nil {
		return nil, err
	}
	return standalonePayloadDigests()
}

func UnregisteredLauncherRetirementPlanSHA256(plan UnregisteredLauncherRetirementPlan) (string, error) {
	raw, err := apkExecutionJSON(plan)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}

// Inspection never creates a backup, a removal barrier or a creation marker.
func InspectUnregisteredLauncherRetirement(parent context.Context) (_ UnregisteredLauncherRetirementPlan, result error) {
	var empty UnregisteredLauncherRetirementPlan
	expected, err := unregisteredLauncherOperator(parent)
	if err != nil {
		return empty, err
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	o, err := openUnregisteredLauncherObservation(ctx, "/", expected)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, o.Close()) }()
	return inspectOriginalUnregisteredLauncherPlan(o)
}

// Applying retains the original symlink inodes and all private recovery data.
// It does not remove payload, edit native registration or touch shared parents.
// Remaining standalone removal must use the still-present absolute CLI path.
func ApplyUnregisteredLauncherRetirement(parent context.Context, digest string) (string, error) {
	if !validSHA256(digest) {
		return "", errors.New("unregistered launcher retention requires the exact reviewed SHA-256")
	}
	expected, err := unregisteredLauncherOperator(parent)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	prepare := func() error {
		if err := errors.Join(ctx.Err(), preflightHostRemovalMountBoundaries()); err != nil {
			return err
		}
		if err := BeginRemoval(); err != nil {
			return err
		}
		return PrepareFirewallStateForRemoval()
	}
	guard := func() error {
		if err := errors.Join(ctx.Err(), RequireRemovalTombstone(), preflightHostRemovalMountBoundaries()); err != nil {
			return err
		}
		return ReattestFirewallStatePreparedForRemoval()
	}
	_, err = applyUnregisteredLauncherRetention(ctx, "/", digest, expected, prepare, guard, unix.Renameat2)
	if err != nil {
		return "", err
	}
	return filepath.Join("/", unregisteredLauncherRoot, digest), nil
}

// Existing native creation history always retains priority. An explicit
// standalone retention record cannot supersede it or manufacture native origin.
func attestReviewedUnregisteredLaunchersIfPresent(ctx context.Context, host string, payload func() (map[string]string, error)) (bool, error) {
	root, err := os.OpenRoot(host)
	if err != nil {
		return true, err
	}
	_, nativeErr := root.Lstat(strings.TrimPrefix(apkLauncherLifecycleRoot, "/"))
	if nativeErr == nil {
		return false, root.Close()
	}
	if !errors.Is(nativeErr, os.ErrNotExist) {
		return true, errors.Join(nativeErr, root.Close())
	}
	_, presentErr := root.Lstat(unregisteredLauncherRoot)
	closeErr := root.Close()
	if errors.Is(presentErr, os.ErrNotExist) {
		return false, closeErr
	}
	if presentErr != nil || closeErr != nil || payload == nil {
		return true, errors.Join(errors.New("unregistered launcher recovery evidence is unavailable"), presentErr, closeErr)
	}
	expected, err := payload()
	if err != nil {
		return true, err
	}
	return true, attestUnregisteredLauncherRetirementAt(ctx, host, expected)
}

// A fresh inspection of interrupted retention must show the original review,
// not generate a different approval from the already moved subset.
func inspectOriginalUnregisteredLauncherPlan(o *unregisteredLauncherObservation) (_ UnregisteredLauncherRetirementPlan, result error) {
	var empty UnregisteredLauncherRetirementPlan
	if _, err := o.aliases.anchor.Lstat(unregisteredLauncherRoot); errors.Is(err, os.ErrNotExist) {
		return o.plan, o.Revalidate()
	} else if err != nil {
		return empty, err
	}
	store, err := openUnregisteredLauncherStore(o, false)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(store)) }()
	entries, err := readBoundedSharedRemovalEntries(store.root)
	if err != nil {
		return empty, err
	}
	digest := ""
	for _, entry := range entries {
		if entry.Name() == "current" {
			continue
		}
		if !validSHA256(entry.Name()) || digest != "" {
			return empty, errors.New("unregistered launcher recovery generation is ambiguous")
		}
		digest = entry.Name()
	}
	if digest == "" {
		if len(entries) == 0 {
			// Creation of the empty root predates any review or alias effect.
			return o.plan, o.Revalidate()
		}
		return empty, errors.New("unregistered launcher recovery has no original review")
	}
	if err := o.aliases.pinParent(unregisteredLauncherRoot+"/"+digest, true); err != nil {
		return empty, err
	}
	saved, err := openExistingPinnedServiceDirectory(filepath.Join(o.host, unregisteredLauncherRoot, digest))
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(saved)) }()
	plan, _, err := readUnregisteredLauncherPlan(saved, digest)
	if errors.Is(err, os.ErrNotExist) {
		if _, err := inspectUnpublishedLauncherGeneration(o, store, saved, digest); err != nil {
			return empty, err
		}
		return o.plan, o.Revalidate()
	}
	if err != nil {
		return empty, err
	}
	_, _, err = observeUnregisteredAliasRetirement(o, saved, plan)
	if err != nil {
		return empty, err
	}
	return plan, o.Revalidate()
}
