//go:build linux

package wireguardstate

import (
	"errors"
	"reflect"
)

// ConfirmOpenRCPolicyFenceDurability reestablishes durability of exact retained
// state after a previous process may have stopped between publication and fsync.
// A visible pathname alone never authorizes subsequent native runtime effects.
func ConfirmOpenRCPolicyFenceDurability(root string, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return errors.New("fence durability requires retained host exclusion")
	}
	if err := guard(); err != nil {
		return err
	}
	expected, err := InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil || expected.Intent == nil {
		return errors.Join(errors.New("missing retained service-fence intent"), err)
	}
	check := func() error {
		if err := guard(); err != nil {
			return err
		}
		current, err := InspectOpenRCPolicyFence(root, uid, gid)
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
	return synchronizePolicyArtifacts(root, uid, gid, records, []string{"/etc/conf.d"}, check)
}

// ConfirmPolicyTransitionDurability synchronizes the exact observed journal,
// stages, live pair and archives before a reviewed recovery advances them.
func ConfirmPolicyTransitionDurability(root string, uid, gid uint32, guard func() error) error {
	if guard == nil {
		return errors.New("policy durability requires retained host exclusion")
	}
	if err := guard(); err != nil {
		return err
	}
	expected, err := InspectPolicyTransition(root, uid, gid)
	if err != nil || expected.State == "" {
		return errors.Join(errors.New("missing retained policy transition"), err)
	}
	check := func() error {
		if err := guard(); err != nil {
			return err
		}
		current, err := InspectPolicyTransition(root, uid, gid)
		if err != nil || !reflect.DeepEqual(current, expected) {
			return errors.Join(errors.New("policy state changed during synchronization"), err)
		}
		return nil
	}
	records := []Artifact{expected.serverLive, expected.manifestLive}
	for _, record := range []*Artifact{expected.Journal, expected.Prepared, expected.Receipt, expected.ServerArchive, expected.ManifestArchive, expected.serverStage, expected.manifestStage} {
		if record != nil {
			records = append(records, *record)
		}
	}
	return synchronizePolicyArtifacts(root, uid, gid, records, []string{"/etc/wireguard"}, check)
}

func synchronizePolicyArtifacts(root string, uid, gid uint32, records []Artifact, directories []string, guard func() error) error {
	seen := map[string]Artifact{}
	for _, record := range records {
		if record.Path == "" {
			continue
		}
		if prior, ok := seen[record.Path]; ok {
			if !sameArtifact(prior, record) {
				return errors.New("contradictory synchronization identity")
			}
			continue
		}
		seen[record.Path] = record
		if err := syncExactPolicyArtifact(root, record, uid, gid, guard); err != nil {
			return err
		}
	}
	for _, path := range directories {
		if err := guard(); err != nil {
			return err
		}
		directory, err := openPinnedDirectory(root, path, uid, gid)
		if err != nil {
			return err
		}
		err = errors.Join(syncPolicyDurabilityFile(directory.file), directory.file.Close())
		if err != nil {
			return err
		}
		if err := guard(); err != nil {
			return err
		}
	}
	return guard()
}
