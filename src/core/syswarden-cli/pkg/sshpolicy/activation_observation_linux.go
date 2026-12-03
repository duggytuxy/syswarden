//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"golang.org/x/sys/unix"
)

const sshActivationObservationName = "activation-observation.json"
const sshActivationObservationPurpose = "syswarden-ssh-activation-reload-observation-v1"
const sshConsumedActivationObservationPurpose = "syswarden-ssh-qualified-policy-consumption-v2"

// Exact kernel observations bind future access to this post-reload generation.
// They do not by themselves prove consumption of every policy directive.
type sshActivationObservation struct {
	Schema               int    `json:"schema"`
	Purpose              string `json:"purpose"`
	Transaction          string `json:"transaction"`
	Plan                 string `json:"plan_sha256"`
	Parser               string `json:"parser_sha256"`
	Intent               string `json:"intent_sha256"`
	IntentImage          string `json:"intent_image_sha256"`
	Publication          string `json:"publication_sha256"`
	Target               string `json:"target_sha256"`
	Method               string `json:"method"`
	ProcessSummarySHA256 string `json:"process_summary_sha256"`
	BeforeSocketsSHA256  string `json:"before_sockets_sha256"`
	AfterSocketsSHA256   string `json:"after_sockets_sha256"`
	Build                string `json:"qualified_build_sha256,omitempty"`
	Inputs               string `json:"qualified_inputs_sha256,omitempty"`
	Environment          string `json:"qualified_environment_sha256,omitempty"`
	Configuration        string `json:"consumed_configuration_sha256,omitempty"`
}

func readSSHActivationObservationImage(journal *sshJournal) (*sshFileImage, error) {
	if journal == nil {
		return nil, ErrInventoryUnsafe
	}
	if err := journal.recheck(); err != nil {
		return nil, err
	}
	image, err := readSSHPrivateChild(journal.directory, sshActivationObservationName, journal.uid, maxSSHJournalBytes)
	if errors.Is(err, unix.ENOENT) {
		return nil, journal.recheck()
	}
	if err != nil {
		return nil, err
	}
	return &image, journal.recheck()
}

func decodeSSHActivationObservation(owned *sshOwnedPublication, intentImage, image sshFileImage) (sshActivationObservation, error) {
	var record sshActivationObservation
	if owned == nil {
		return record, ErrInventoryUnsafe
	}
	var intent sshActivationIntent
	if err := json.Unmarshal(intentImage.data, &intent); err != nil {
		return record, ErrInventoryUnsafe
	}
	canonicalIntent, err := json.Marshal(intent)
	if err != nil || !bytes.Equal(canonicalIntent, intentImage.data) {
		return record, ErrInventoryUnsafe
	}
	if err := json.Unmarshal(image.data, &record); err != nil {
		return record, ErrInventoryUnsafe
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, image.data) {
		return sshActivationObservation{}, ErrInventoryUnsafe
	}
	publication, err := sshActivationDigest(owned.inventory)
	if err != nil {
		return sshActivationObservation{}, err
	}
	for _, hash := range []string{record.ProcessSummarySHA256, record.BeforeSocketsSHA256, record.AfterSocketsSHA256} {
		if !lowerDigest.MatchString(hash) {
			return sshActivationObservation{}, ErrInventoryUnsafe
		}
	}
	if !validSSHConsumptionObservation(record.Schema, record.Purpose, record.Build, record.Inputs, record.Environment, record.Configuration) || record.Method != sshRuntimeRecoveryObservationMethod ||
		record.Transaction != owned.prepared.Transaction || record.Plan != owned.prepared.PlanSHA256 || record.Parser != owned.prepared.ParserSHA256 ||
		record.Intent != digestBytes(intentImage.data) || record.IntentImage != sshImageDigest(intentImage) || record.Publication != publication ||
		record.Target != intent.Target || record.BeforeSocketsSHA256 == record.AfterSocketsSHA256 {
		return sshActivationObservation{}, ErrInventoryChanged
	}
	return record, nil
}

func publishSSHActivationObservation(ctx context.Context, owned *sshOwnedPublication, intent sshFileImage,
	observed *sshRestoringReloadObservation, pinned **sshFileImage, guard func() error) (sshFileImage, error) {
	if owned == nil || observed == nil || pinned == nil || *pinned != nil || guard == nil {
		return sshFileImage{}, ErrInventoryUnsafe
	}
	if err := observed.recheck(ctx, guard); err != nil {
		return sshFileImage{}, err
	}
	var activation sshActivationIntent
	if err := json.Unmarshal(intent.data, &activation); err != nil || observed.target != activation.Target {
		return sshFileImage{}, ErrInventoryChanged
	}
	before, beforeErr := sshActivationDigest(observed.listeners.before)
	after, afterErr := sshActivationDigest(observed.after)
	publication, publicationErr := sshActivationDigest(owned.inventory)
	if err := errors.Join(beforeErr, afterErr, publicationErr, observed.recheck(ctx, guard)); err != nil {
		return sshFileImage{}, err
	}
	record := sshActivationObservation{1, sshActivationObservationPurpose, owned.prepared.Transaction,
		owned.prepared.PlanSHA256, owned.prepared.ParserSHA256, digestBytes(intent.data), sshImageDigest(intent), publication,
		observed.target, sshRuntimeRecoveryObservationMethod, observed.processSummary, before, after, "", "", "", ""}
	if observed.consumption != nil {
		c := observed.consumption
		record.Schema, record.Purpose = 2, sshConsumedActivationObservationPurpose
		record.Build, record.Inputs, record.Environment, record.Configuration = c.Build, c.Inputs, c.Environment, c.Configuration
	}
	wire, err := json.Marshal(record)
	if err != nil {
		return sshFileImage{}, err
	}
	image, err := owned.journal.writeRecordImage(sshActivationObservationName, wire)
	if err != nil {
		return sshFileImage{}, err
	}
	*pinned = &image
	if err := observed.recheck(ctx, guard); err != nil {
		return sshFileImage{}, err
	}
	decoded, err := decodeSSHActivationObservation(owned, intent, image)
	if err != nil || decoded != record {
		return sshFileImage{}, errors.Join(ErrInventoryChanged, err)
	}
	return image, observed.recheck(ctx, guard)
}
