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

// ActivationExchange delegates approval and fresh authentication to an
// independently provisioned controller. No controller private key or target
// authentication credential belongs in the target-side coordinator.
type ActivationExchange struct {
	Approve      func(context.Context, AccessRequestPreview) (string, error)
	Authenticate func(context.Context, AccessChallengePublication) ([]byte, error)
}

// ActivationCompletion preserves acknowledged partial facts on failure.
// Accepted requires the qualified consumption contract, current independently
// signed access and a durable terminal record in this same guarded invocation.
type ActivationCompletion struct {
	Schema                   int      `json:"schema"`
	Operation                string   `json:"operation"`
	Transaction              string   `json:"transaction,omitempty"`
	PlanSHA256               string   `json:"plan_sha256"`
	RecoverySHA256           string   `json:"recovery_sha256,omitempty"`
	BuildSHA256              string   `json:"build_sha256,omitempty"`
	AcceptanceSHA256         string   `json:"acceptance_sha256,omitempty"`
	PublicationDurable       bool     `json:"publication_durable"`
	ReloadIntentDurable      bool     `json:"reload_intent_durable"`
	ReloadObservationDurable bool     `json:"reload_observation_durable"`
	IssuanceDurable          bool     `json:"issuance_durable"`
	ReceiptDurable           bool     `json:"receipt_durable"`
	AcceptanceDurable        bool     `json:"acceptance_durable"`
	EvidenceRetired          bool     `json:"evidence_retired"`
	RetainedBackups          []string `json:"retained_backups,omitempty"`
	Accepted                 bool     `json:"accepted"`
	RecoveryRequired         bool     `json:"recovery_required"`
}

const sshActivationAcceptedName = "activation-accepted.json"
const sshActivationAcceptedPurpose = "syswarden-qualified-ssh-activation-accepted-v1"

type sshActivationAccepted struct {
	Schema           int    `json:"schema"`
	Purpose          string `json:"purpose"`
	Transaction      string `json:"transaction"`
	Plan             string `json:"plan_sha256"`
	Parser           string `json:"parser_sha256"`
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

// ActivateSystemdPolicy is explicit opt-in only. It never runs from package
// installation, invents approval, enrolls a key or retries an occupied journal.
// Unsupported stock builds or administrator input extensions fail before writes.
func ActivateSystemdPolicy(parent context.Context, planSHA256, enrollmentSHA256 string, exchange ActivationExchange) (result ActivationCompletion, err error) {
	result = ActivationCompletion{Schema: 1, Operation: "activate", PlanSHA256: planSHA256}
	if err = validateSSHAccessAdapter(parent, planSHA256, enrollmentSHA256, true); err != nil {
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
			result.RecoveryRequired = result.Transaction != ""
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
			result.RecoveryRequired = result.Transaction != ""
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
			result.RecoveryRequired = result.Transaction != ""
		}
	}()
	opener := func(ctx context.Context, plan, enrollment string) (*sshMigrationSession, error) {
		session, err := openSSHMigrationSession(ctx, plan, enrollment)
		if err != nil {
			return session, err
		}
		selected, err := inspectPlan(session.root, session.uid)
		if err != nil || selected.summary.PlanSHA256 != plan {
			return session, errors.Join(ErrInventoryChanged, err)
		}
		if err := qualifySSHCandidate(ctx, selected, session.deps.run, func() error { return errors.Join(qualified.check(), session.deps.checkParser()) }); err != nil {
			return session, err
		}
		check := session.deps.checkParser
		session.deps.checkParser = func() error { return errors.Join(qualified.check(), check()) }
		session.bind = func(ctx context.Context, guard func() error) (sshActivationLease, error) {
			return bindSSHSystemdTargetWithBuild(ctx, guard, nil, qualified)
		}
		return session, nil
	}
	callbacks := sshForwardAccessExchange{
		review: func(ctx context.Context, preview AccessRequestPreview) (string, error) {
			if err := qualified.check(); err != nil {
				return "", err
			}
			approved, err := exchange.Approve(ctx, preview)
			return approved, errors.Join(err, qualified.check())
		},
		probe: func(ctx context.Context, publication AccessChallengePublication) ([]byte, error) {
			if err := qualified.check(); err != nil {
				return nil, err
			}
			receipt, err := exchange.Authenticate(ctx, publication)
			return receipt, errors.Join(err, qualified.check())
		},
	}
	forward, err := runSSHForwardSession(ctx, planSHA256, enrollmentSHA256, opener, callbacks)
	result.Transaction = forward.Migration.Transaction
	result.PublicationDurable = forward.Migration.Published
	result.ReloadIntentDurable = forward.Migration.IntentDurable
	result.ReloadObservationDurable = forward.Migration.ObservationDurable
	result.IssuanceDurable, result.ReceiptDurable = forward.IssuanceDurable, forward.RecordDurable
	result.RecoveryRequired = forward.RecoveryRequired
	if err != nil {
		return result, err
	}
	acceptance, durable, err := acceptSSHForwardSession(ctx, planSHA256, enrollmentSHA256, qualified, forward)
	result.AcceptanceSHA256, result.AcceptanceDurable = acceptance, durable
	if err != nil {
		return result, err
	}
	result.Accepted, result.RecoveryRequired = true, false
	return result, nil
}

func acceptSSHForwardSession(ctx context.Context, plan, enrollment string, qualified *sshQualifiedBuild, forward sshForwardResult) (accepted string, durable bool, err error) {
	if qualified == nil || !forward.Migration.ObservationDurable || !forward.IssuanceDurable || !forward.RecordDurable {
		return "", false, ErrInventoryUnsafe
	}
	session, err := openSSHAccessSession(ctx, plan, enrollment)
	if err != nil {
		return "", false, err
	}
	defer func() { err = errors.Join(err, session.close()) }()
	last := session.clock()
	var fresh func(time.Time) error
	guard := func() error {
		now := session.clock()
		if now.Before(last) || now.Round(0).Before(last.Round(0)) {
			return ErrInventoryChanged
		}
		last = now
		var freshErr error
		if fresh != nil {
			freshErr = fresh(now)
		}
		return errors.Join(freshErr, ctx.Err(), qualified.check(), session.check(), session.authority.recheck())
	}
	if err := guard(); err != nil {
		return "", false, err
	}
	issuance, err := readSSHPrivateChild(session.journal.directory, sshAccessIssuanceName, 0, maxSSHAccessIssuanceBytes)
	if err != nil || sshImageDigest(issuance) != forward.IssuanceImageSHA256 {
		return "", false, errors.Join(ErrInventoryChanged, err)
	}
	issued, err := decodeSSHAccessIssuance(issuance.data, forward.IssuanceSHA256, session.authority, session.clock())
	if err != nil {
		return "", false, err
	}
	evidence, err := readSSHPrivateChild(session.journal.directory, sshAccessEvidenceName, 0, maxSSHAccessEvidenceBytes)
	if err != nil {
		return "", false, err
	}
	approval := sshAccessEvidenceApproval{forward.RecordSHA256, digestBytes(issued.Challenge), session.authority.controller}
	record, verified, _, err := decodeSSHAccessEvidence(evidence.data, approval, session.clock())
	if err != nil {
		return "", false, err
	}
	if record.Issuance != forward.IssuanceImageSHA256 || !bytes.Equal(record.Request, issued.Request) || !bytes.Equal(record.Challenge, issued.Challenge) {
		return "", false, ErrInventoryChanged
	}
	input, err := copySSHAccessReceiptInput(sshAccessReceiptInput{record.Request, record.Challenge, record.Receipt, approval.ChallengeSHA256, approval.Controller})
	if err != nil {
		return "", false, err
	}
	if _, err := verifySSHAccessReceipt(input, session.clock()); err != nil {
		return "", false, err
	}
	fresh = func(now time.Time) error { _, err := verifySSHAccessReceipt(input, now); return err }

	_, err = withSSHActivationAccessAssessment(ctx, session.journal, plan, session.parser, session.run, guard, session.observe, &evidence, &issuance, false,
		func(ctx context.Context, a *sshActivationAssessment, summary ActivationAssessment, recheck func() error) error {
			if a.observation == nil || digestBytes(a.observation.data) != forward.Migration.ObservationSHA256 {
				return ErrInventoryChanged
			}
			consumption, err := decodeSSHActivationObservation(a.owned, a.intent, *a.observation)
			if err != nil {
				return err
			}
			if consumption.Schema != 2 || consumption.Build != qualified.digest || consumption.Inputs != sshStateInventoryDigest(qualified.inventory) {
				return ErrInventoryUnsafe
			}
			inventory, err := collectInventory(session.journal.root, 0)
			if err != nil || consumption.Configuration != sshStateInventoryDigest(inventory) {
				return errors.Join(ErrInventoryChanged, err)
			}
			request, err := makeSSHActivationAccessRequest(a, summary, session.authority.pins)
			if err != nil || !bytes.Equal(request, record.Request) || digestBytes(request) != forward.RequestSHA256 {
				return errors.Join(ErrInventoryChanged, err)
			}
			history, err := sshActivationDigest(a.owned.records)
			if err != nil || record.Records != history || record.Transaction != forward.Migration.Transaction || record.Transaction != a.owned.prepared.Transaction || record.Plan != plan || record.Parser != session.parser || record.Intent != digestBytes(a.intent.data) || record.Target != a.target {
				return errors.Join(ErrInventoryChanged, err)
			}
			records, err := observeSSHActivationRecordMembership(session.journal, true, true, true, true)
			if err != nil {
				return err
			}
			history, err = sshActivationDigest(records)
			if err != nil {
				return err
			}
			now := session.clock()
			if _, err := verifySSHAccessReceipt(input, now); err != nil {
				return err
			}
			terminal := sshActivationAccepted{1, sshActivationAcceptedPurpose, record.Transaction, plan, session.parser,
				consumption.Build, consumption.Inputs, consumption.Environment, consumption.Configuration,
				digestBytes(a.observation.data), sshImageDigest(*a.observation), verified.RequestSHA256,
				forward.IssuanceSHA256, forward.IssuanceImageSHA256, forward.RecordSHA256, sshImageDigest(evidence), verified.ControllerSHA256, history, now.Unix(), bytes.Clone(session.authority.controller)}
			wire, err := json.Marshal(terminal)
			if err != nil {
				return err
			}
			if err := errors.Join(guard(), recheck()); err != nil {
				return err
			}
			image, err := session.journal.writeRecordImage(sshActivationAcceptedName, wire)
			if err != nil {
				return err
			}
			accepted, durable = digestBytes(wire), true
			a.acceptance = &image
			if err := errors.Join(guard(), recheck()); err != nil {
				return err
			}
			return nil
		})
	session.journal.poisoned = true
	return accepted, durable, err
}
