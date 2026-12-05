//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"fmt"
	"reflect"
)

func apkRemovalImageOnlyPurpose(purpose string) bool {
	return purpose == apkRemovalAbsentImagePurpose || purpose == apkRemovalFirstHookPurpose
}

func apkRemovalFirstHookGateBytes(supervisor int) ([]byte, error) {
	if supervisor <= 1 {
		return nil, errors.New("APK first-hook gate lacks original supervisor")
	}
	return []byte(fmt.Sprintf("#!/proc/%d/fd/3 internal-apk-removal-first-hook\n# binding: %s/binding.json\n", supervisor, apkRemovalFirstHookRoot)), nil
}

func captureAPKRemovalFirstHookScope(ctx context.Context, selected string) (*apkRemovalFirstHookScope, error) {
	args, err := apkRemovalStoppedNativeArguments(selected)
	if err != nil {
		return nil, err
	}
	hooks, err := captureAPKNativeHooksWithNamedGate(ctx, "/", nil, nil, apkRemovalGateName)
	if err != nil {
		return nil, err
	}
	result := &apkRemovalFirstHookScope{Producer: apkRemovalFirstHookProducerProfile, GatePath: apkTransitionGateDirectory + "/" + apkRemovalGateName, SourceDescriptor: 3, NativeArguments: args, Hooks: *hooks, AbortOnly: true}
	if err := validateAPKRemovalFirstHookScope(apkRemovalPreparationScope{Purpose: apkRemovalFirstHookPurpose, Selected: apkRemovalNativeIdentity{PackageName: selected}, FirstHook: result}); err != nil {
		return nil, err
	}
	return result, nil
}

func validateAPKRemovalFirstHookScope(scope apkRemovalPreparationScope) error {
	h := scope.FirstHook
	if scope.Purpose != apkRemovalFirstHookPurpose {
		if h != nil {
			return errors.New("APK legacy preparation cannot carry first-hook authority")
		}
		return nil
	}
	args, err := apkRemovalStoppedNativeArguments(scope.Selected.PackageName)
	if err != nil || h == nil || h.Producer != apkRemovalFirstHookProducerProfile || h.GatePath != apkTransitionGateDirectory+"/"+apkRemovalGateName || h.SourceDescriptor != 3 || !h.AbortOnly || !reflect.DeepEqual(h.NativeArguments, args) {
		return errors.Join(errors.New("APK first-hook scope differs from its fixed abort-only producer"), err)
	}
	seen := map[string]bool{}
	for _, e := range h.Hooks.Entries {
		if seen[e.Path] {
			return errors.New("APK first-hook original inventory repeats a path")
		}
		seen[e.Path] = true
		switch e.Path {
		case ".", "etc", "etc/apk", "lib", "lib/apk", apkTransitionGateDirectory, "lib/apk/commit_hooks.d":
			if e.Absent {
				if e.Path != "lib/apk/commit_hooks.d" || e.Identity != (apkTransitionIdentity{}) || e.LinkTarget != "" || len(e.Content) != 0 {
					return errors.New("APK first-hook requires its existing protected hook directory")
				}
				continue
			}
			if e.Identity.Device == 0 || e.Identity.Inode == 0 || e.Identity.Mode&0170000 != 0040000 || e.Identity.Mode&0022 != 0 || e.Identity.UID != 0 || e.Identity.GID != 0 || e.LinkTarget != "" || len(e.Content) != 0 {
				return errors.New("APK first-hook original hook ancestry differs")
			}
		case apkTransitionGateDirectory + "/syswarden-recovery":
			digest := apkTransitionDigest(e.Content)
			if e.Absent || e.LinkTarget != "" || digest != apkRecoveryHookSHA256 && digest != APKRecoveryHookSHA256() {
				return errors.New("APK first-hook recovery hook is not recognized")
			}
		default:
			return errors.New("APK first-hook original inventory has a foreign or existing gate")
		}
	}
	for _, name := range []string{".", "etc", "etc/apk", "lib", "lib/apk", apkTransitionGateDirectory, "lib/apk/commit_hooks.d"} {
		if !seen[name] {
			return errors.New("APK first-hook original hook ancestry is incomplete")
		}
	}
	return nil
}

func validateAPKRemovalFirstHookInsertion(before, after apkNativeHookProposal, gate apkTransitionHostEntry) error {
	if len(after.Entries) != len(before.Entries)+1 {
		return errors.New("APK first-hook publication changed unrelated inventory")
	}
	expected := map[string]apkTransitionHostEntry{}
	for _, e := range before.Entries {
		expected[e.Path] = e
	}
	count := 0
	for _, e := range after.Entries {
		if e.Path == gate.Path {
			if !reflect.DeepEqual(e, gate) {
				return errors.New("APK first-hook published gate differs")
			}
			count++
			continue
		}
		old, ok := expected[e.Path]
		if !ok {
			return errors.New("APK first-hook publication added a foreign entry")
		}
		if e.Path == apkTransitionGateDirectory {
			e.Identity.Size = old.Identity.Size
			e.Identity.ModifiedSec = old.Identity.ModifiedSec
			e.Identity.ModifiedNS = old.Identity.ModifiedNS
			e.Identity.ChangedSec = old.Identity.ChangedSec
			e.Identity.ChangedNS = old.Identity.ChangedNS
		}
		if !reflect.DeepEqual(e, old) {
			return errors.New("APK first-hook publication changed unrelated hook state")
		}
		delete(expected, e.Path)
	}
	if count != 1 || len(expected) != 0 {
		return errors.New("APK first-hook publication lost original inventory")
	}
	return nil
}
