//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"time"
)

func validSSHRestoredFileCount(schema, count, bindings int) bool {
	// The separate generation binding only belongs to an accepted runtime
	// restoration. Its decoder must establish its full provenance.
	if bindings != 0 {
		if schema == 1 {
			return false
		}
		count -= bindings
	}
	return (schema == 1 && count >= 8 && count <= 13) || (schema == 2 && count >= 19 && count <= 23) ||
		(schema == 3 && count >= 21 && count <= 23+4*maxSSHRestorationGenerations)
}

func requiredSSHRuntimeRetirementRecords() []string {
	names := []string{sshMarkerName, sshPreparedRecord, sshActivationIntentName, sshRuntimeRecoveryName, sshRuntimeRecoveryReloadName, sshRuntimeRecoveryObservationName, sshRestoredAccessIssuanceName, sshRestoredAccessEvidenceName, sshRestorationAcceptedName}
	for step := 1; step <= 3; step++ {
		names = append(names, sshPublicationName(step, false), sshPublicationName(step, true))
	}
	for step := 1; step <= 2; step++ {
		names = append(names, sshRuntimeRecoveryPhase(step, false), sshRuntimeRecoveryPhase(step, true))
	}
	return names
}

func restoredSSHRecordVersion(schema int, name string) bool {
	if schema == 1 {
		return restoredSSHRecordName(name)
	}
	if schema == 3 {
		if _, _, ok := parseSSHRestorationGenerationName(name); ok {
			return true
		}
	}
	if schema != 2 && schema != 3 {
		return false
	}
	for _, required := range requiredSSHRuntimeRetirementRecords() {
		if name == required {
			return true
		}
	}
	return name == sshLegacyResumeName || name == sshBootWitnessName || name == sshBootTargetName || name == sshActivationObservationName || name == sshActivationAcceptedName || name == sshAccessEvidenceName || name == sshAccessIssuanceName
}

// This validates a historical acceptance for private archival custody. It grants
// neither current runtime acceptance nor authority to replay a reload or probe.
func inspectSSHRuntimeRestoredHistory(journal *sshJournal) (migrationPlan, sshStoredInventory, error) {
	fail := func(err error) (migrationPlan, sshStoredInventory, error) {
		return migrationPlan{}, sshStoredInventory{}, errors.Join(ErrInventoryChanged, err)
	}
	if journal == nil || journal.retained == nil || (journal.retained.record.Schema != 2 && journal.retained.record.Schema != 3) {
		return fail(ErrInventoryUnsafe)
	}
	r := journal.retained.record
	if r.Schema == 3 {
		_, latest, err := readSSHRestorationGenerationHistory(journal)
		if err != nil || latest == nil || latest.image == nil {
			return fail(err)
		}
		journal.generation = latest
	}
	records := maps.Clone(r.Files)
	for name := range records {
		if sshRestorationExchangeRecord(name) {
			delete(records, name)
		}
	}
	if journal.generation != nil {
		digest, err := sshActivationDigest(records)
		if err != nil || digest != journal.generation.intent.BaseRecords || journal.generation.intent.Plan != r.Plan {
			return fail(err)
		}
	}
	wire, err := journal.readRecord(sshRuntimeRecoveryName)
	if err != nil {
		return fail(err)
	}
	var intent sshRuntimeRecoveryIntent
	if err := json.Unmarshal(wire, &intent); err != nil {
		return fail(err)
	}
	canonical, err := json.Marshal(intent)
	if err != nil || !bytes.Equal(wire, canonical) {
		return fail(err)
	}
	prepared, plan, err := validateSSHRuntimeRecoveryHistory(journal, intent, r.Plan, r.Parser, records, false)
	if err != nil {
		return fail(err)
	}
	expectedRecords := len(intent.Records) + 7 + sshRecoveryBindingCount(records)
	authority, err := sealedSSHRecoveryApproval(journal, prepared, intent, records, digestBytes(wire))
	if err != nil || len(records) != expectedRecords {
		return fail(err)
	}
	intent.Target = authority.Target
	recovery, selection := authority.Digest, authority.Selection
	preparedHash, err := sshActivationDigest(prepared)
	if err != nil {
		return fail(err)
	}
	terminal, err := journal.readSSHPhaseWithSelection(sshRuntimeRecoveryPhase(2, true), 2, true, prepared, preparedHash, intent.Before.SelectionGeneration)
	if err != nil || terminal.After == nil {
		return fail(err)
	}
	start := sshRollbackStart{1, prepared.Transaction, preparedHash, 3, intent.Before}
	position, _, err := matchSSHRecordedRollback(journal, prepared, start, *terminal.After, sshRuntimeRecoveryPhase)
	if err != nil || position != (sshPublicationPosition{2, "complete"}) || !matchesSSHRecovery(*terminal.After, MainPath, prepared.MainBefore) || terminal.After.Nodes[DropInPath] != (sshStoredStamp{}) {
		return fail(err)
	}
	restored, err := sshActivationDigest(*terminal.After)
	if err != nil {
		return fail(err)
	}
	reload, err := journal.readRecord(sshRuntimeRecoveryReloadName)
	if err != nil {
		return fail(err)
	}
	observation, image, err := readSSHRuntimeRecoveryObservation(journal, intent, recovery, restored, reload)
	if err != nil || image == nil || observation.Schema != 2 {
		return fail(err)
	}
	read := func(name string, value any) (sshFileImage, error) {
		name = sshRestorationRecordName(journal, name)
		image, err := readSSHPrivateChild(journal.directory, name, journal.uid, maxSSHJournalBytes)
		if err != nil || sshImageDigest(image) != r.Files[name] {
			return image, errors.Join(ErrInventoryChanged, err)
		}
		if err := json.Unmarshal(image.data, value); err != nil {
			return image, err
		}
		canonical, err := json.Marshal(value)
		if err != nil || !bytes.Equal(canonical, image.data) {
			return image, errors.Join(ErrInventoryUnsafe, err)
		}
		return image, nil
	}
	var accepted sshRestorationAccepted
	if _, err := read(sshRestorationAcceptedName, &accepted); err != nil {
		return fail(err)
	}
	var issuance sshRestoredAccessIssuance
	issued, err := read(sshRestoredAccessIssuanceName, &issuance)
	if err != nil {
		return fail(err)
	}
	var evidence sshRestoredAccessEvidence
	proven, err := read(sshRestoredAccessEvidenceName, &evidence)
	if err != nil {
		return fail(err)
	}
	historyRecords := maps.Clone(r.Files)
	delete(historyRecords, sshRestorationRecordName(journal, sshRestorationAcceptedName))
	history, err := sshActivationDigest(historyRecords)
	if err != nil {
		return fail(err)
	}
	for _, digest := range []string{accepted.Transaction, accepted.Plan, accepted.Recovery, accepted.Parser, accepted.Restored, accepted.Build, accepted.Inputs, accepted.Environment, accepted.Configuration, accepted.Observation, accepted.ObservationImage, accepted.Request, accepted.Issuance, accepted.IssuanceImage, accepted.Evidence, accepted.EvidenceImage, accepted.Controller, accepted.History} {
		if !lowerDigest.MatchString(digest) {
			return fail(ErrInventoryUnsafe)
		}
	}
	acceptedSchema, acceptedPurpose := 1, sshRestorationAcceptedPurpose
	if r.Schema == 3 {
		acceptedSchema, acceptedPurpose = 2, sshRestorationGenerationAcceptedPurpose
	}
	if accepted.Schema != acceptedSchema || accepted.Purpose != acceptedPurpose || accepted.Transaction != r.Transaction || accepted.Plan != r.Plan || accepted.Recovery != recovery || accepted.Parser != r.Parser || accepted.Restored != restored ||
		accepted.Build != observation.Build || accepted.Inputs != observation.Inputs || accepted.Environment != observation.Environment || accepted.Configuration != observation.Configuration || accepted.Observation != digestBytes(image.data) || accepted.ObservationImage != sshImageDigest(*image) ||
		accepted.Request != digestBytes(issuance.Request) || accepted.Issuance != digestBytes(issued.data) || accepted.IssuanceImage != sshImageDigest(issued) || accepted.Evidence != digestBytes(proven.data) || accepted.EvidenceImage != sshImageDigest(proven) || accepted.Controller != evidence.Controller || accepted.History != history || accepted.AcceptedAt < evidence.AssessedAt || evidence.AssessedAt <= 0 {
		return fail(ErrInventoryChanged)
	}
	if issuance.Schema != sshRestorationExchangeVersion(journal) || evidence.Schema != issuance.Schema || !validSSHRestoredAccessRecordVersion(issuance.Schema, issuance.Domain, false) || !validSSHRestoredAccessRecordVersion(evidence.Schema, evidence.Domain, true) || !issuance.RecoveryRequired || !evidence.RecoveryRequired ||
		issuance.Transaction != r.Transaction || issuance.Plan != r.Plan || issuance.Recovery != recovery || issuance.Parser != r.Parser || issuance.Restored != restored || issuance.ReloadIntent != digestBytes(reload) || issuance.Target != intent.Target ||
		evidence.Transaction != issuance.Transaction || evidence.Plan != issuance.Plan || evidence.Recovery != issuance.Recovery || evidence.Parser != issuance.Parser || evidence.Restored != issuance.Restored || evidence.ReloadIntent != issuance.ReloadIntent || evidence.Target != issuance.Target || evidence.Records != issuance.Records || evidence.Enrollment != issuance.Enrollment || evidence.EnrollmentImage != issuance.EnrollmentImage || evidence.Issuance != sshImageDigest(issued) || !bytes.Equal(evidence.Request, issuance.Request) || !bytes.Equal(evidence.Challenge, issuance.Challenge) {
		return fail(ErrInventoryChanged)
	}
	if digestBytes(accepted.ControllerPublic) != accepted.Controller {
		return fail(ErrInventoryChanged)
	}
	input := sshAccessReceiptInput{issuance.Request, issuance.Challenge, evidence.Receipt, digestBytes(issuance.Challenge), accepted.ControllerPublic}
	if _, err := verifySSHAccessReceiptWithParser(input, time.Unix(accepted.AcceptedAt, 0), normalizedSSHRestoredAccessRequest); err != nil {
		return fail(err)
	}
	challenge, err := parseSSHAccessChallenge(issuance.Challenge, digestBytes(issuance.Challenge), time.Unix(accepted.AcceptedAt, 0))
	if err != nil || challenge.Controller != accepted.Controller || challenge.Request != accepted.Request {
		return fail(err)
	}
	request, err := parseSSHRestoredAccessRequest(issuance.Request, accepted.Request)
	if err != nil || request.Schema != sshRestorationExchangeVersion(journal) || request.Transaction != r.Transaction || request.Plan != r.Plan || request.Recovery != recovery || request.Target != intent.Target || request.ReloadIntent != digestBytes(reload) {
		return fail(err)
	}
	if journal.generation != nil {
		var generation sshGenerationRestoredAccessRequest
		if err := json.Unmarshal(issuance.Request, &generation); err != nil || generation.Generation != journal.generation.intent.Generation ||
			generation.GenerationSHA256 != digestBytes(journal.generation.image.data) || generation.GenerationImageSHA256 != sshImageDigest(*journal.generation.image) ||
			journal.generation.intent.Recovery != recovery || journal.generation.intent.Build != observation.Build || journal.generation.intent.Inputs != observation.Inputs {
			return fail(err)
		}
		generation.Schema, generation.Domain = 2, sshObservedRestoredAccessRequestDomain
		baseRequest, err := json.Marshal(generation.sshObservedRestoredAccessRequest)
		if err != nil || digestBytes(baseRequest) != journal.generation.intent.BaseRequest {
			return fail(err)
		}
	}
	// The original terminal digest stays byte-for-byte historical. Custody
	// checks carry the independently sealed selection generation forward.
	expected := *terminal.After
	expected.SelectionGeneration = selection
	return plan, expected, journal.recheck()
}

func retireSSHAcceptedRestoration(ctx context.Context, root *os.File, plan, accepted string, q *sshQualifiedBuild, generation string) (backups []string, err error) {
	if q == nil || !lowerDigest.MatchString(accepted) {
		return nil, ErrInventoryUnsafe
	}
	ownerImage, err := verifySSHStateOwner(root, 0)
	if err != nil {
		return nil, err
	}
	owner, err := decodeSSHOwner(ownerImage.data, 0)
	if err != nil {
		return nil, err
	}
	journal, err := openSSHJournal(root, 0)
	if err != nil {
		return nil, err
	}
	if generation != "" {
		if err := selectSSHRestorationGeneration(journal, generation); err != nil {
			return nil, errors.Join(err, journal.Close())
		}
	}
	terminal, readErr := readSSHPrivateChild(journal.directory, sshRestorationRecordName(journal, sshRestorationAcceptedName), 0, maxSSHJournalBytes)
	prepared, preparedErr := journal.read()
	observationImage, observationErr := readSSHPrivateChild(journal.directory, sshRuntimeRecoveryObservationName, 0, maxSSHJournalBytes)
	evidenceImage, evidenceErr := readSSHPrivateChild(journal.directory, sshRestorationRecordName(journal, sshRestoredAccessEvidenceName), 0, maxSSHJournalBytes)
	err = errors.Join(readErr, preparedErr, observationErr, evidenceErr, journal.Close())
	if err != nil || digestBytes(terminal.data) != accepted || prepared.PlanSHA256 != plan {
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	var acceptance sshRestorationAccepted
	var observation sshRuntimeRecoveryObservation
	var evidence sshRestoredAccessEvidence
	if err := errors.Join(json.Unmarshal(terminal.data, &acceptance), json.Unmarshal(observationImage.data, &observation), json.Unmarshal(evidenceImage.data, &evidence)); err != nil {
		return nil, err
	}
	if acceptance.Observation != digestBytes(observationImage.data) || acceptance.ObservationImage != sshImageDigest(observationImage) || acceptance.Evidence != digestBytes(evidenceImage.data) || acceptance.EvidenceImage != sshImageDigest(evidenceImage) || acceptance.Controller != digestBytes(acceptance.ControllerPublic) || observation.Schema != 2 || !validSSHRestoredConsumptionObservation(observation) || observation.Build != q.digest || observation.Inputs != sshStateInventoryDigest(q.inventory) {
		return nil, ErrInventoryChanged
	}
	daemon, err := openSSHD(root, 0)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, daemon.file.Close()) }()
	last := time.Now()
	receipt := sshAccessReceiptInput{evidence.Request, evidence.Challenge, evidence.Receipt, digestBytes(evidence.Challenge), acceptance.ControllerPublic}
	check := func() error {
		now := time.Now()
		if now.Before(last) || now.Unix() < acceptance.AcceptedAt {
			return ErrInventoryChanged
		}
		last = now
		_, accessErr := verifySSHAccessReceiptWithParser(receipt, now, normalizedSSHRestoredAccessRequest)
		return errors.Join(accessErr, ctx.Err(), q.check(), recheckSSHPinnedHelper(root, 0, daemon.parent+"/sshd", daemon.file, daemon.state, q.custody))
	}
	checkGeneration := func() error {
		if err := check(); err != nil {
			return err
		}
		inventory, err := collectInventory(root, 0)
		if err != nil || sshStateInventoryDigest(inventory) != observation.Configuration {
			return errors.Join(ErrInventoryChanged, err)
		}
		endpoints, err := observeSSHEndpoints(ctx, inventory, daemon.digest, daemon.run, check, observeSSHConfiguredListeners)
		if err != nil {
			return err
		}
		process, err := sshActivationDigest(endpoints.Listeners.Process)
		if err != nil || process != observation.ProcessSummarySHA256 || endpoints.Listeners.SocketsSHA256 != observation.AfterSocketsSHA256 {
			return errors.Join(ErrInventoryChanged, err)
		}
		return check()
	}
	if err := checkGeneration(); err != nil {
		return nil, err
	}
	if err := retireSSHRestoredTransaction(ctx, root, 0, owner.Instance, plan, daemon.digest, daemon.run, check, sshProvisionDefaults()); err != nil {
		return nil, err
	}
	prefix := "/var/lib/syswarden/" + sshRestoredPrefix + owner.Instance
	backups = []string{prefix, prefix + ".owner.json", prefix + ".intent.json", prefix + ".complete.json"}
	main, err := sshMainStagePath(prepared.Transaction)
	if err != nil {
		return nil, err
	}
	drop, err := sshDropStagePath(prepared.Transaction)
	if err != nil {
		return nil, err
	}
	return append(backups, main, drop), checkGeneration()
}
