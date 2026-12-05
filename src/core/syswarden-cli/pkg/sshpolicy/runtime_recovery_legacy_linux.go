//go:build linux

package sshpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
)

const sshLegacyResumeName = "runtime-recovery-selection.json"
const sshLegacyResumePurpose = "syswarden-ssh-resume-v3-restore-original-v1"

// Only an inverse started by the V3 writer needs a second immutable record.
// The original intent and every inverse record already present are pinned by
// their private file images. New phases can be appended after this approval.
type sshLegacyResume struct {
	Purpose   string            `json:"purpose"`
	Recovery  string            `json:"original_recovery_sha256"`
	Selection string            `json:"selection_generation_sha256"`
	Records   map[string]string `json:"reviewed_inverse_records"`
}

func inspectSSHLegacyResume(journal *sshJournal, records map[string]string, selection, original string) (sshLegacyResume, string, error) {
	if (selection != "" && !lowerDigest.MatchString(selection)) || !lowerDigest.MatchString(original) || !lowerDigest.MatchString(records[sshRuntimeRecoveryName]) {
		return sshLegacyResume{}, "", ErrInventoryUnsafe
	}
	inverse := map[string]string{sshRuntimeRecoveryName: records[sshRuntimeRecoveryName]}
	for step := 1; step <= 2; step++ {
		for _, done := range []bool{false, true} {
			name := sshRuntimeRecoveryPhase(step, done)
			if image, ok := records[name]; ok {
				inverse[name] = image
			}
		}
	}
	binding := sshLegacyResume{sshLegacyResumePurpose, original, selection, inverse}
	if expected := records[sshLegacyResumeName]; expected != "" {
		image, err := readSSHPrivateChild(journal.directory, sshLegacyResumeName, journal.uid, 2048)
		if err != nil || sshImageDigest(image) != expected {
			return sshLegacyResume{}, "", errors.Join(ErrInventoryChanged, err)
		}
		var retained sshLegacyResume
		if err := json.Unmarshal(image.data, &retained); err != nil {
			return sshLegacyResume{}, "", err
		}
		canonical, err := json.Marshal(retained)
		if err != nil || !bytes.Equal(canonical, image.data) || retained.Purpose != binding.Purpose ||
			retained.Recovery != original || !lowerDigest.MatchString(retained.Selection) || (selection != "" && retained.Selection != selection) ||
			retained.Records[sshRuntimeRecoveryName] != inverse[sshRuntimeRecoveryName] {
			return sshLegacyResume{}, "", errors.Join(ErrInventoryChanged, err)
		}
		for name, digest := range retained.Records {
			if !lowerDigest.MatchString(digest) || inverse[name] != digest {
				return sshLegacyResume{}, "", ErrInventoryChanged
			}
		}
		binding = retained
	} else if selection == "" {
		return sshLegacyResume{}, "", ErrInventoryUnsafe
	}
	digest, err := sshActivationDigest(binding)
	return binding, digest, err
}

type sshRecoveryApproval struct {
	Digest, Selection, Target, Boot string
	Witness                         *sshRecoveryBootWitness
}

// A terminal reader verifies the exact retained bindings. Live callers compare
// the approved generation with their own full inventory. Archive readback
// continues to verify the retained records after the runtime has exited.
func sealedSSHRecoveryApproval(journal *sshJournal, prepared sshPreparation, intent sshRuntimeRecoveryIntent, records map[string]string, original string) (sshRecoveryApproval, error) {
	result := sshRecoveryApproval{Digest: original, Selection: intent.Before.SelectionGeneration, Target: intent.Target}
	if records[sshLegacyResumeName] != "" {
		if prepared.Schema != 1 || intent.Before.SelectionGeneration != "" {
			return result, ErrInventoryUnsafe
		}
		binding, digest, err := inspectSSHLegacyResume(journal, records, "", original)
		if err != nil {
			return result, err
		}
		result.Digest, result.Selection = digest, binding.Selection
	}
	state, err := readSSHRecoveryBootHistory(journal, prepared, intent, records, original)
	if err != nil {
		return result, err
	}
	if state.witnessDigest != "" {
		if result.Selection != "" && result.Selection != state.witness.Selection {
			return result, ErrInventoryChanged
		}
		result.Selection, result.Boot, result.Witness = state.witness.Selection, state.witness.Boot, &state.witness
	}
	if state.targetDigest != "" {
		result.Digest, result.Boot, result.Target = records[sshBootTargetName], state.target.Boot, state.target.Target
	}
	return result, nil
}
