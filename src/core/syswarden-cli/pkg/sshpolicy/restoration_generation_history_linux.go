//go:build linux

package sshpolicy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"maps"
	"time"
)

func decodeSSHRestorationHistoryImage(image sshFileImage, value any) error {
	if err := json.Unmarshal(image.data, value); err != nil {
		return ErrInventoryUnsafe
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, image.data) {
		return errors.Join(ErrInventoryUnsafe, err)
	}
	return nil
}

// Historical exchanges must have the right origin before a new generation can
// preserve them. Expired challenges and rotated enrollments remain historical;
// this inspection never treats them as fresh authority or repairs their bytes.
func inspectSSHRestorationExchangeHistory(journal *sshJournal, images map[string]sshFileImage) error {
	if len(images) == 0 {
		return nil
	}
	names, err := sshDirectoryNames(journal.directory, 26+4*maxSSHRestorationGenerations)
	if err != nil {
		return err
	}
	base := map[string]string{}
	read := func(name string, value any) (sshFileImage, error) {
		image, err := readSSHPrivateChild(journal.directory, name, journal.uid, maxSSHJournalBytes)
		if err != nil {
			return image, err
		}
		return image, decodeSSHRestorationHistoryImage(image, value)
	}
	for _, name := range names {
		if sshRestorationExchangeRecord(name) {
			continue
		}
		image, err := readSSHPrivateChild(journal.directory, name, journal.uid, maxSSHJournalBytes)
		if err != nil {
			return err
		}
		base[name] = sshImageDigest(image)
	}
	var recovery sshRuntimeRecoveryIntent
	recoveryImage, err := read(sshRuntimeRecoveryName, &recovery)
	if err != nil {
		return err
	}
	prepared, _, err := validateSSHRuntimeRecoveryHistory(journal, recovery, recovery.Plan, recovery.Parser, base, false)
	if err != nil {
		return err
	}
	expectedRecords := len(recovery.Records) + 7 + sshRecoveryBindingCount(base)
	authority, err := sealedSSHRecoveryApproval(journal, prepared, recovery, base, digestBytes(recoveryImage.data))
	if err != nil || len(base) != expectedRecords {
		return errors.Join(ErrInventoryChanged, err)
	}
	recovery.Target = authority.Target
	recoveryDigest := authority.Digest
	preparedHash, err := sshActivationDigest(prepared)
	if err != nil {
		return err
	}
	terminal, err := journal.readSSHPhaseWithSelection(sshRuntimeRecoveryPhase(2, true), 2, true, prepared, preparedHash, recovery.Before.SelectionGeneration)
	if err != nil || terminal.After == nil {
		return errors.Join(ErrInventoryChanged, err)
	}
	restored, err := sshActivationDigest(*terminal.After)
	if err != nil {
		return err
	}
	reload, err := journal.readRecord(sshRuntimeRecoveryReloadName)
	if err != nil {
		return err
	}
	observation, observed, err := readSSHRuntimeRecoveryObservation(journal, recovery, recoveryDigest, restored, reload)
	if err != nil || observed == nil || observation.Schema != 2 {
		return errors.Join(ErrInventoryChanged, err)
	}
	baseDigest, err := sshActivationDigest(base)
	if err != nil {
		return err
	}
	runtimeGeneration, err := sshActivationDigest([]string{"ssh-restored-runtime-generation-v1", observation.ProcessSummarySHA256, observation.AfterSocketsSHA256})
	if err != nil {
		return err
	}
	history := maps.Clone(base)
	for generation := 0; generation <= maxSSHRestorationGenerations; generation++ {
		issuanceName, evidenceName, acceptedName := sshRestoredAccessIssuanceName, sshRestoredAccessEvidenceName, sshRestorationAcceptedName
		version := 2
		var intent sshRestorationGenerationIntent
		var intentImage sshFileImage
		if generation > 0 {
			var present bool
			intentImage, present = images[sshRestorationGenerationName(generation, "intent")]
			if !present {
				break
			}
			if err := decodeSSHRestorationHistoryImage(intentImage, &intent); err != nil {
				return err
			}
			if intent.Plan != recovery.Plan || intent.Recovery != recoveryDigest || intent.Build != observation.Build || intent.Inputs != observation.Inputs || intent.BaseRecords != baseDigest {
				return ErrInventoryChanged
			}
			history[sshRestorationGenerationName(generation, "intent")] = sshImageDigest(intentImage)
			issuanceName, evidenceName, acceptedName = sshRestorationGenerationName(generation, "issuance"), sshRestorationGenerationName(generation, "evidence"), sshRestorationGenerationName(generation, "accepted")
			version = 3
		}
		issued, present := images[issuanceName]
		if !present {
			continue
		}
		var issuance sshRestoredAccessIssuance
		if err := decodeSSHRestorationHistoryImage(issued, &issuance); err != nil {
			return err
		}
		if issuance.Schema != version || !validSSHRestoredAccessRecordVersion(version, issuance.Domain, false) || !issuance.RecoveryRequired || issuance.Transaction != recovery.Transaction || issuance.Plan != recovery.Plan || issuance.Recovery != recoveryDigest || issuance.Parser != recovery.Parser || issuance.Restored != restored || issuance.ReloadIntent != digestBytes(reload) || issuance.Target != recovery.Target || issuance.Records != baseDigest || !lowerDigest.MatchString(issuance.Enrollment) || !lowerDigest.MatchString(issuance.EnrollmentImage) {
			return ErrInventoryChanged
		}
		request, err := parseSSHRestoredAccessRequest(issuance.Request, digestBytes(issuance.Request))
		if err != nil || request.Schema != version || request.Transaction != issuance.Transaction || request.Plan != issuance.Plan || request.Recovery != issuance.Recovery || request.Restored != restored || request.ReloadIntent != issuance.ReloadIntent || request.Target != issuance.Target {
			return errors.Join(ErrInventoryChanged, err)
		}
		var observedRequest sshObservedRestoredAccessRequest
		if err := json.Unmarshal(issuance.Request, &observedRequest); err != nil {
			return err
		}
		if observedRequest.ReloadObservation != digestBytes(observed.data) || observedRequest.ReloadObservationImage != sshImageDigest(*observed) || observedRequest.RuntimeGeneration != runtimeGeneration {
			return ErrInventoryChanged
		}
		if generation > 0 {
			var generated sshGenerationRestoredAccessRequest
			if err := json.Unmarshal(issuance.Request, &generated); err != nil {
				return err
			}
			observedRequest.Schema, observedRequest.Domain = 2, sshObservedRestoredAccessRequestDomain
			baseRequest, err := json.Marshal(observedRequest)
			if err != nil || digestBytes(baseRequest) != intent.BaseRequest || generated.Generation != generation || generated.GenerationSHA256 != digestBytes(intentImage.data) || generated.GenerationImageSHA256 != sshImageDigest(intentImage) {
				return errors.Join(ErrInventoryChanged, err)
			}
		}
		var unchecked sshAccessChallenge
		if err := json.Unmarshal(issuance.Challenge, &unchecked); err != nil {
			return ErrInventoryUnsafe
		}
		challenge, err := parseSSHAccessChallenge(issuance.Challenge, digestBytes(issuance.Challenge), time.Unix(unchecked.IssuedAt, 0))
		if err != nil || challenge.Request != digestBytes(issuance.Request) {
			return errors.Join(ErrInventoryChanged, err)
		}
		history[issuanceName] = sshImageDigest(issued)
		proven, present := images[evidenceName]
		if !present {
			continue
		}
		var evidence sshRestoredAccessEvidence
		if err := decodeSSHRestorationHistoryImage(proven, &evidence); err != nil {
			return err
		}
		if evidence.Schema != version || !validSSHRestoredAccessRecordVersion(version, evidence.Domain, true) || !evidence.RecoveryRequired || evidence.Transaction != issuance.Transaction || evidence.Plan != issuance.Plan || evidence.Recovery != issuance.Recovery || evidence.Parser != issuance.Parser || evidence.Restored != issuance.Restored || evidence.ReloadIntent != issuance.ReloadIntent || evidence.Target != issuance.Target || evidence.Records != issuance.Records || evidence.Enrollment != issuance.Enrollment || evidence.EnrollmentImage != issuance.EnrollmentImage || evidence.Issuance != sshImageDigest(issued) || !bytes.Equal(evidence.Request, issuance.Request) || !bytes.Equal(evidence.Challenge, issuance.Challenge) || evidence.Controller != challenge.Controller {
			return ErrInventoryChanged
		}
		if err := inspectSSHRestorationHistoricalReceipt(issuance, evidence); err != nil {
			return err
		}
		history[evidenceName] = sshImageDigest(proven)
		acceptedImage, present := images[acceptedName]
		if !present {
			continue
		}
		var accepted sshRestorationAccepted
		if err := decodeSSHRestorationHistoryImage(acceptedImage, &accepted); err != nil {
			return err
		}
		historyDigest, err := sshActivationDigest(history)
		if err != nil {
			return err
		}
		acceptedSchema, purpose := 1, sshRestorationAcceptedPurpose
		if generation > 0 {
			acceptedSchema, purpose = 2, sshRestorationGenerationAcceptedPurpose
		}
		if accepted.Schema != acceptedSchema || accepted.Purpose != purpose || accepted.Transaction != recovery.Transaction || accepted.Plan != recovery.Plan || accepted.Recovery != issuance.Recovery || accepted.Parser != recovery.Parser || accepted.Restored != restored || accepted.Build != observation.Build || accepted.Inputs != observation.Inputs || accepted.Environment != observation.Environment || accepted.Configuration != observation.Configuration || accepted.Observation != digestBytes(observed.data) || accepted.ObservationImage != sshImageDigest(*observed) || accepted.Request != digestBytes(issuance.Request) || accepted.Issuance != digestBytes(issued.data) || accepted.IssuanceImage != sshImageDigest(issued) || accepted.Evidence != digestBytes(proven.data) || accepted.EvidenceImage != sshImageDigest(proven) || accepted.Controller != evidence.Controller || digestBytes(accepted.ControllerPublic) != accepted.Controller || accepted.History != historyDigest || accepted.AcceptedAt < evidence.AssessedAt {
			return ErrInventoryChanged
		}
		input := sshAccessReceiptInput{issuance.Request, issuance.Challenge, evidence.Receipt, digestBytes(issuance.Challenge), accepted.ControllerPublic}
		if _, err := verifySSHAccessReceiptWithParser(input, time.Unix(accepted.AcceptedAt, 0), normalizedSSHRestoredAccessRequest); err != nil {
			return err
		}
		history[acceptedName] = sshImageDigest(acceptedImage)
	}
	return journal.recheck()
}

// An evidence-only record does not retain the old public enrollment. Check its
// canonical signed payload and bindings without inventing signature authority.
// Only a historical terminal supplies the independently recorded public key.
func inspectSSHRestorationHistoricalReceipt(issued sshRestoredAccessIssuance, evidence sshRestoredAccessEvidence) error {
	challenge, err := parseSSHAccessChallenge(issued.Challenge, digestBytes(issued.Challenge), time.Unix(evidence.AssessedAt, 0))
	if err != nil {
		return err
	}
	request, err := normalizedSSHRestoredAccessRequest(issued.Request, challenge.Request)
	if err != nil {
		return err
	}
	if len(evidence.Receipt) == 0 || len(evidence.Receipt) > maxSSHAccessReceiptBytes {
		return ErrInventoryBounds
	}
	var signed sshAccessSignedReceipt
	if err := json.Unmarshal(evidence.Receipt, &signed); err != nil {
		return ErrInventoryUnsafe
	}
	canonical, err := json.Marshal(signed)
	if err != nil || !bytes.Equal(canonical, evidence.Receipt) || len(signed.Payload) == 0 || len(signed.Payload) > maxSSHAccessReceiptBytes || len(signed.Signature) != ed25519.SignatureSize {
		return ErrInventoryUnsafe
	}
	var receipt sshAccessReceipt
	if err := json.Unmarshal(signed.Payload, &receipt); err != nil {
		return ErrInventoryUnsafe
	}
	canonical, err = json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, signed.Payload) || receipt.Schema != 1 || receipt.Domain != sshAccessReceiptDomain || receipt.Challenge != digestBytes(issued.Challenge) || receipt.StartedAt < challenge.IssuedAt || receipt.CompletedAt < receipt.StartedAt || receipt.CompletedAt > evidence.AssessedAt || receipt.CompletedAt >= challenge.ExpiresAt || !receipt.Batch.RecoveryRequired || receipt.Batch.RequestSHA256 != challenge.Request || len(receipt.Batch.Observations) != len(request.Routes) {
		return ErrInventoryUnsafe
	}
	seen := map[string]bool{}
	pinID := func(pin sshAccessPin) sshAccessIdentity {
		return sshAccessIdentity{pin.Address, pin.User, digestBytes(pin.HostKey), digestBytes(pin.ClientKey)}
	}
	for index, route := range request.Routes {
		observed := receipt.Batch.Observations[index]
		var jump *sshAccessIdentity
		if route.Jump != nil {
			id := pinID(*route.Jump)
			jump = &id
		}
		binding := sshAccessBinding{request.Transaction, request.Plan, request.Intent, request.Target, challenge.Request, route.Access}
		expected, err := sshAccessBindingDigest(binding, pinID(route.Target), jump)
		if err != nil || observed.BindingSHA256 != expected || !observed.RecoveryRequired || (route.Jump == nil && observed.JumpSessionSHA256 != "") {
			return ErrInventoryUnsafe
		}
		values := []string{observed.ChallengeSHA256, observed.SessionSHA256}
		if route.Jump != nil {
			values = append(values, observed.JumpSessionSHA256)
		}
		for _, value := range values {
			if !lowerDigest.MatchString(value) || seen[value] {
				return ErrInventoryUnsafe
			}
			seen[value] = true
		}
	}
	return nil
}
