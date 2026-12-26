//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"
)

const sshRestorationAcceptedName = "restoration-accepted.json"
const sshRestorationAcceptedPurpose = "syswarden-qualified-ssh-restoration-accepted-v1"
const sshRestorationGenerationAcceptedPurpose = "syswarden-qualified-ssh-restoration-accepted-v2"

type sshRestorationAccepted struct {
	Schema           int    `json:"schema"`
	Purpose          string `json:"purpose"`
	Transaction      string `json:"transaction"`
	Plan             string `json:"plan_sha256"`
	Recovery         string `json:"recovery_sha256"`
	Parser           string `json:"parser_sha256"`
	Restored         string `json:"restored_sha256"`
	Build            string `json:"qualified_build_sha256"`
	Inputs           string `json:"qualified_inputs_sha256"`
	Environment      string `json:"qualified_environment_sha256"`
	Configuration    string `json:"consumed_configuration_sha256"`
	Observation      string `json:"consumption_observation_sha256"`
	ObservationImage string `json:"consumption_observation_image_sha256"`
	Request          string `json:"request_sha256"`
	Issuance         string `json:"issuance_sha256"`
	IssuanceImage    string `json:"issuance_image_sha256"`
	Evidence         string `json:"evidence_sha256"`
	EvidenceImage    string `json:"evidence_image_sha256"`
	Controller       string `json:"controller_sha256"`
	History          string `json:"history_sha256"`
	AcceptedAt       int64  `json:"accepted_at"`
	ControllerPublic []byte `json:"controller_public_key"`
}

// RestoreSystemdPolicy requires independent approval of the exact recovery and
// a separate controller enrollment for original-policy restoration. It restores
// only the original owned inodes, performs one guarded re-exec and authenticates
// a fresh connection before writing durable acceptance. It never replays a
// consumed reload intent or derives restoration authority from activation access.
// A fully recorded qualified observation may resume before challenge issuance
// or with its exact unexpired unanswered challenge, after same-generation
// validation, explicit history synchronization and independent reapproval.
func RestoreSystemdPolicy(parent context.Context, planSHA256, recoverySHA256, enrollmentSHA256 string, exchange ActivationExchange) (result ActivationCompletion, err error) {
	return restoreSystemdPolicy(parent, planSHA256, recoverySHA256, enrollmentSHA256, "", exchange)
}

// RestoreSystemdPolicyWithExchangeRecovery requires explicit review of an exact
// append-only generation. Earlier exchanges remain immutable historical data.
func RestoreSystemdPolicyWithExchangeRecovery(parent context.Context, planSHA256, recoverySHA256, enrollmentSHA256, generationSHA256 string, exchange ActivationExchange) (ActivationCompletion, error) {
	if !lowerDigest.MatchString(generationSHA256) {
		return ActivationCompletion{Schema: 1, Operation: "restore-original", PlanSHA256: planSHA256, RecoverySHA256: recoverySHA256, RecoveryRequired: true}, ErrInventoryUnsafe
	}
	return restoreSystemdPolicy(parent, planSHA256, recoverySHA256, enrollmentSHA256, generationSHA256, exchange)
}

func restoreSystemdPolicy(parent context.Context, planSHA256, recoverySHA256, enrollmentSHA256, generationSHA256 string, exchange ActivationExchange) (result ActivationCompletion, err error) {
	result = ActivationCompletion{Schema: 1, Operation: "restore-original", PlanSHA256: planSHA256, RecoverySHA256: recoverySHA256, RecoveryRequired: true}
	if err = validateSSHRestoredAccessAdapter(parent, planSHA256, recoverySHA256, enrollmentSHA256, true); err != nil {
		return result, err
	}
	if exchange.Approve == nil || exchange.Authenticate == nil {
		return result, ErrInventoryUnsafe
	}
	ctx, cancel := context.WithTimeout(parent, 4*time.Minute)
	defer cancel()
	lifecycle, err := acquireSSHMutationLifecycle(ctx)
	if err != nil {
		return result, err
	}
	defer func() {
		err = errors.Join(err, lifecycle.RequireNoRemoval(), lifecycle.Close())
		if err != nil {
			result.Accepted = false
			// Restoration starts with an existing transaction. An early refusal
			// or failed continuation must never report that recovery is clear.
			result.RecoveryRequired = true
		}
	}()
	root, err := os.Open("/")
	if err != nil {
		return result, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
		if err != nil {
			result.Accepted = false
			result.RecoveryRequired = true
		}
	}()
	qualified, err := pinSSHQualifiedBuild(ctx, root, 0)
	if err != nil {
		return result, err
	}
	result.BuildSHA256 = qualified.digest
	defer func() {
		err = errors.Join(err, qualified.check(), qualified.Close())
		if err != nil {
			result.Accepted = false
			result.RecoveryRequired = true
		}
	}()
	authority, err := openSSHRestoredAccessAuthority(root, 0, planSHA256, recoverySHA256, enrollmentSHA256, time.Now)
	if err != nil {
		return result, err
	}
	defer func() {
		err = errors.Join(err, authority.Close())
		if err != nil {
			result.Accepted = false
			result.RecoveryRequired = true
		}
	}()
	check := func() error { return errors.Join(ctx.Err(), qualified.check(), authority.recheck()) }
	if generationSHA256 != "" {
		err := withSSHRestoredAccessSession(ctx, planSHA256, recoverySHA256, enrollmentSHA256, openSSHRestoredAccessSession, func(s *sshAccessSession) error {
			_, err := inspectSSHRestorationGeneration(ctx, s, planSHA256, recoverySHA256, qualified.digest, sshStateInventoryDigest(qualified.inventory), generationSHA256,
				func() error { return errors.Join(check(), s.check(), s.authority.recheck()) }, true)
			return err
		})
		if err != nil {
			return result, err
		}
	}
	accessOpen := sshRestorationGenerationOpener(openSSHRestoredAccessSession, generationSHA256)
	mutatingAccessOpen := sshRestorationGenerationOpener(openSSHMutatingRestoredAccessSession, generationSHA256)
	opener := func(ctx context.Context) (*sshRecoverySession, error) {
		session, err := openSSHRecoverySession(ctx)
		if err != nil {
			return session, err
		}
		originalCheck := session.check
		session.check = func() error { return errors.Join(check(), originalCheck()) }
		session.bind = func(ctx context.Context, guard func() error, anchor *sshRecoveryPolicyAnchor) (sshActivationLease, error) {
			if anchor == nil {
				return nil, ErrInventoryUnsafe
			}
			return bindSSHSystemdTargetWithBuild(ctx, guard, anchor, qualified)
		}
		return session, nil
	}
	restored, issued, resumed, err := resumeSSHRestorationSession(ctx, planSHA256, recoverySHA256, enrollmentSHA256, qualified, generationSHA256)
	if err == nil && !resumed {
		restored, err = runSSHRecoverySession(ctx, planSHA256, recoverySHA256, true, opener)
	}
	result.Transaction = restored.Transaction
	result.PublicationDurable = restored.ConfigurationRestored
	result.ReloadIntentDurable = restored.IntentDurable
	result.ReloadObservationDurable = restored.ReloadObservationDurable
	result.IssuanceDurable = issued.IssuanceDurable
	if err != nil {
		return result, err
	}
	if !restored.ConfigurationRestored || (!resumed && !restored.RequestReturned) || !restored.ReloadObservationDurable || !lowerDigest.MatchString(restored.ReloadObservationSHA256) {
		return result, ErrInventoryUnsafe
	}
	if err := check(); err != nil {
		return result, err
	}
	var preview AccessRequestPreview
	if issued.IssuanceDurable {
		preview = AccessRequestPreview{RequestSHA256: digestBytes(issued.Request), Request: bytes.Clone(issued.Request), RecoveryRequired: true}
	} else {
		preview, err = prepareSystemdRestoredAccessRequest(ctx, planSHA256, recoverySHA256, enrollmentSHA256, accessOpen)
		if err != nil {
			return result, err
		}
	}
	request, err := parseSSHRestoredAccessRequest(preview.Request, preview.RequestSHA256)
	version := 2
	if generationSHA256 != "" {
		version = 3
	}
	if err != nil || request.Schema != version || request.Transaction != restored.Transaction || request.Plan != planSHA256 || request.Recovery != recoverySHA256 {
		return result, errors.Join(ErrInventoryChanged, err)
	}
	expected := bytes.Clone(preview.Request)
	preview.Request = bytes.Clone(expected)
	approved, approvalErr := exchange.Approve(ctx, preview)
	if approvalErr != nil {
		return result, errors.Join(errors.New("independent restoration request approval failed; recovery remains required"), ctx.Err())
	}
	if err := check(); err != nil {
		return result, err
	}
	if approved != preview.RequestSHA256 {
		return result, errors.New("independent restoration request approval differs; recovery remains required")
	}
	if issued.IssuanceDurable {
		// Reobserve the same exact issuance after external approval. An elapsed
		// deadline, new receipt, revoked authority or generation drift refuses
		// before delivering credentials or creating any new evidence.
		_, err = inspectSystemdRestoredAccess(ctx, planSHA256, recoverySHA256, enrollmentSHA256, issued.IssuanceSHA256, issued.IssuanceImageSHA256, "", accessOpen)
	} else {
		issued, err = issueSystemdRestoredAccessChallenge(ctx, planSHA256, recoverySHA256, enrollmentSHA256, approved, 3*time.Minute, mutatingAccessOpen)
	}
	result.IssuanceDurable = issued.IssuanceDurable
	if err != nil {
		return result, err
	}
	if !issued.IssuanceDurable || issued.Transaction != restored.Transaction || !bytes.Equal(issued.Request, expected) || len(issued.Challenge) == 0 {
		return result, ErrInventoryChanged
	}
	if err := check(); err != nil {
		return result, err
	}
	delivery := issued
	delivery.Request, delivery.Challenge = bytes.Clone(issued.Request), bytes.Clone(issued.Challenge)
	receipt, probeErr := exchange.Authenticate(ctx, delivery)
	if probeErr != nil {
		return result, errors.Join(errors.New("independent restoration authentication failed; recovery remains required"), ctx.Err())
	}
	if err := check(); err != nil {
		return result, err
	}
	if len(receipt) == 0 || len(receipt) > maxSSHAccessReceiptBytes {
		return result, ErrInventoryBounds
	}
	recorded, err := recordSystemdRestoredAccessReceipt(ctx, planSHA256, recoverySHA256, enrollmentSHA256, issued.IssuanceSHA256, issued.IssuanceImageSHA256, bytes.Clone(receipt), mutatingAccessOpen)
	result.ReceiptDurable = recorded.RecordDurable
	if err != nil {
		return result, err
	}
	if !recorded.RecordDurable || recorded.Transaction != restored.Transaction {
		return result, ErrInventoryChanged
	}
	accepted, durable, err := acceptSSHRestoredSession(ctx, planSHA256, recoverySHA256, enrollmentSHA256, qualified, restored, issued, recorded, generationSHA256)
	result.AcceptanceSHA256, result.AcceptanceDurable = accepted, durable
	if err != nil {
		return result, err
	}
	backups, err := retireSSHAcceptedRestoration(ctx, root, planSHA256, accepted, qualified, generationSHA256)
	result.RetainedBackups, result.EvidenceRetired = backups, len(backups) == 6
	if err != nil {
		return result, err
	}
	if !result.EvidenceRetired {
		return result, ErrInventoryUnsafe
	}
	result.Accepted, result.RecoveryRequired = true, false
	return result, nil
}

func acceptSSHRestoredSession(ctx context.Context, plan, recovery, enrollment string, q *sshQualifiedBuild, restored RuntimeRecoverySummary, issued AccessChallengePublication, recorded AccessReceiptPublication, generation string) (accepted string, durable bool, err error) {
	if q == nil || !restored.ReloadObservationDurable || !issued.IssuanceDurable || !recorded.RecordDurable {
		return "", false, ErrInventoryUnsafe
	}
	s, err := sshRestorationGenerationOpener(openSSHRestoredAccessSession, generation)(ctx, plan, recovery, enrollment)
	if err != nil {
		return "", false, err
	}
	defer func() { err = errors.Join(err, s.close()) }()
	var issuance sshRestoredAccessIssuance
	authorize, last := sshRestoredAccessClockGuard(ctx, s.authority, s.clock, &issuance.Challenge)
	issuance, image, err := readSSHRestoredAccessIssuance(s.journal, s.authority, issued.IssuanceSHA256, issued.IssuanceImageSHA256, *last)
	if err != nil {
		return "", false, err
	}
	evidenceImage, err := readSSHPrivateChild(s.journal.directory, sshRestorationRecordName(s.journal, sshRestoredAccessEvidenceName), 0, maxSSHAccessEvidenceBytes)
	if err != nil || digestBytes(evidenceImage.data) != recorded.RecordSHA256 {
		return "", false, errors.Join(ErrInventoryChanged, err)
	}
	var evidence sshRestoredAccessEvidence
	if err := json.Unmarshal(evidenceImage.data, &evidence); err != nil {
		return "", false, err
	}
	canonical, err := json.Marshal(evidence)
	if err != nil || !bytes.Equal(canonical, evidenceImage.data) {
		return "", false, errors.Join(ErrInventoryUnsafe, err)
	}
	input := sshAccessReceiptInput{issuance.Request, issuance.Challenge, evidence.Receipt, digestBytes(issuance.Challenge), s.authority.controller}
	check := func() error {
		authErr := authorize()
		_, receiptErr := verifySSHAccessReceiptWithParser(input, *last, normalizedSSHRestoredAccessRequest)
		return errors.Join(authErr, receiptErr, q.check(), s.check())
	}
	if err := check(); err != nil {
		return "", false, err
	}
	if evidence.Schema != sshRestorationExchangeVersion(s.journal) || issuance.Schema != evidence.Schema || !validSSHRestoredAccessRecordVersion(evidence.Schema, evidence.Domain, true) || !evidence.RecoveryRequired ||
		evidence.Transaction != issuance.Transaction || evidence.Plan != issuance.Plan || evidence.Recovery != issuance.Recovery || evidence.ReloadIntent != issuance.ReloadIntent || evidence.Restored != issuance.Restored ||
		evidence.Target != issuance.Target || evidence.Parser != issuance.Parser || evidence.Records != issuance.Records || evidence.Enrollment != issuance.Enrollment || evidence.EnrollmentImage != issuance.EnrollmentImage ||
		evidence.Controller != digestBytes(s.authority.controller) || evidence.Issuance != issued.IssuanceImageSHA256 || !bytes.Equal(evidence.Request, issuance.Request) || !bytes.Equal(evidence.Challenge, issuance.Challenge) || evidence.AssessedAt <= 0 || evidence.AssessedAt > last.Unix() {
		return "", false, ErrInventoryChanged
	}
	_, err = withSSHRestoredAccessAssessment(ctx, s.journal, plan, recovery, s.parser, s.run, check, s.observe, &image, &evidenceImage,
		func(a *sshRestoredAccessAssessment, summary RecoveryAssessment, recheck func() error) error {
			if err := matchSSHRestoredAccessIssuance(a, summary, s.parser, s.authority, issuance); err != nil {
				return err
			}
			observation, err := readSSHPrivateChild(s.journal.directory, sshRuntimeRecoveryObservationName, 0, maxSSHJournalBytes)
			if err != nil || digestBytes(observation.data) != restored.ReloadObservationSHA256 || sshImageDigest(observation) != restored.ReloadObservationImageSHA256 {
				return errors.Join(ErrInventoryChanged, err)
			}
			var consumption sshRuntimeRecoveryObservation
			if err := json.Unmarshal(observation.data, &consumption); err != nil {
				return err
			}
			if consumption.Schema != 2 || !validSSHRestoredConsumptionObservation(consumption) || consumption.Build != q.digest || consumption.Inputs != sshStateInventoryDigest(q.inventory) || consumption.Restored != summary.RestoredSHA256 {
				return ErrInventoryUnsafe
			}
			inventory, err := collectInventory(s.journal.root, 0)
			if err != nil || consumption.Configuration != sshStateInventoryDigest(inventory) {
				return errors.Join(ErrInventoryChanged, err)
			}
			records, err := observeSSHRuntimeRecoveryRecordsWithAccess(s.journal, &image, &evidenceImage)
			if err != nil {
				return err
			}
			records = sshRestorationCompleteRecords(s.journal, records)
			records[sshRestorationRecordName(s.journal, sshRestoredAccessIssuanceName)] = sshImageDigest(image)
			records[sshRestorationRecordName(s.journal, sshRestoredAccessEvidenceName)] = sshImageDigest(evidenceImage)
			history, err := sshActivationDigest(records)
			if err != nil {
				return err
			}
			if err := errors.Join(check(), recheck()); err != nil {
				return err
			}
			terminal := sshRestorationAccepted{1, sshRestorationAcceptedPurpose, summary.Transaction, plan, recovery, s.parser, summary.RestoredSHA256,
				consumption.Build, consumption.Inputs, consumption.Environment, consumption.Configuration,
				digestBytes(observation.data), sshImageDigest(observation), digestBytes(issuance.Request), issued.IssuanceSHA256, issued.IssuanceImageSHA256,
				recorded.RecordSHA256, sshImageDigest(evidenceImage), digestBytes(s.authority.controller), history, last.Unix(), bytes.Clone(s.authority.controller)}
			if generation != "" {
				terminal.Schema, terminal.Purpose = 2, sshRestorationGenerationAcceptedPurpose
			}
			wire, err := json.Marshal(terminal)
			if err != nil {
				return err
			}
			terminalImage, err := s.journal.writeRecordImage(sshRestorationAcceptedName, wire)
			if err != nil {
				return err
			}
			accepted, durable = digestBytes(wire), true
			a.acceptance = &terminalImage
			return errors.Join(check(), recheck())
		})
	s.journal.poisoned = true
	return accepted, durable, err
}
