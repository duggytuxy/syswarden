//go:build linux

package wireguardstate

import (
	"errors"
	"reflect"
)

// ConfirmSystemdPolicyFenceDurability reestablishes durability of exact retained
// state after a previous process may have stopped between publication and fsync.
// A visible pathname alone never authorizes subsequent native runtime effects.
func ConfirmSystemdPolicyFenceDurability(root string, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return errors.New("fence durability requires retained host exclusion")
	}
	if err := guard(); err != nil {
		return err
	}
	expected, err := InspectSystemdPolicyFence(root, uid, gid)
	if err != nil || expected.Intent == nil {
		return errors.Join(errors.New("missing retained service-fence intent"), err)
	}
	check := func() error {
		if err := guard(); err != nil {
			return err
		}
		current, err := InspectSystemdPolicyFence(root, uid, gid)
		if err != nil || !reflect.DeepEqual(current, expected) {
			return errors.Join(errors.New("service-fence state changed during synchronization"), err)
		}
		return nil
	}
	var records []Artifact
	for _, record := range []*Artifact{expected.Intent, expected.Stage, expected.Prepared, expected.Fence, expected.Receipt, expected.Retained} {
		if record != nil {
			records = append(records, *record)
		}
	}
	return synchronizePolicyArtifacts(root, uid, gid, records, []string{"/etc/systemd/system"}, check)
}

// ConfirmInactiveSystemdPolicyCompletion repairs durability uncertainty only
// for the already exact completed pair and retained service-fence lineage.
// It neither edits bytes nor changes services, runtime or ownership history.
func ConfirmInactiveSystemdPolicyCompletion(root string, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return errors.New("policy completion requires retained host exclusion")
	}
	if err := guard(); err != nil {
		return err
	}
	state, err := InspectPolicyTransition(root, uid, gid)
	if err != nil || !state.Complete || state.State != "complete" {
		return errors.Join(errors.New("policy files are not complete"), err)
	}
	source, err := state.OriginalPolicy()
	if err != nil {
		return err
	}
	fence, err := InspectSystemdPolicyFence(root, uid, gid)
	if err != nil || !fence.Retired || !fence.BindsOwnedPolicy(source, fence.ApprovalSHA256) {
		return errors.Join(errors.New("policy service-fence lineage is incomplete"), err)
	}
	check := func() error {
		if err := guard(); err != nil {
			return err
		}
		current, err := InspectPolicyTransition(root, uid, gid)
		if err != nil || !reflect.DeepEqual(current, state) {
			return errors.Join(errors.New("completed policy changed during synchronization"), err)
		}
		currentFence, err := InspectSystemdPolicyFence(root, uid, gid)
		if err != nil || !reflect.DeepEqual(currentFence, fence) {
			return errors.Join(errors.New("completed policy fence changed during synchronization"), err)
		}
		return nil
	}
	records := []Artifact{state.serverLive, state.manifestLive, *state.Receipt, *state.ServerArchive, *state.ManifestArchive, *fence.Intent, *fence.Receipt, *fence.Retained}
	return synchronizePolicyArtifacts(root, uid, gid, records, []string{"/etc/wireguard", "/etc/systemd/system"}, check)
}
