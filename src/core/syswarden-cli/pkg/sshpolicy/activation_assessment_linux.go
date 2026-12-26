//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"time"
)

// ActivationAssessment reports current observations after a recorded attempt.
// It cannot establish whether the signal was sent, whether the daemon consumed
// that policy, or whether access works. RecoveryRequired is always true on
// success. This is not authority to retry, roll back or retire the journal.
type ActivationAssessment struct {
	Schema                       int             `json:"schema"`
	Publication                  OwnedSummary    `json:"publication"`
	Endpoints                    EndpointSummary `json:"endpoints"`
	IntentSHA256                 string          `json:"intent_sha256"`
	TargetSHA256                 string          `json:"target_sha256"`
	IntentObserved               bool            `json:"intent_observed"`
	RecoveryRequired             bool            `json:"recovery_required"`
	ReloadObservationObserved    bool            `json:"reload_observation_observed,omitempty"`
	ReloadObservationSHA256      string          `json:"reload_observation_sha256,omitempty"`
	ReloadObservationImageSHA256 string          `json:"reload_observation_image_sha256,omitempty"`
	RuntimeGenerationSHA256      string          `json:"runtime_generation_sha256,omitempty"`
}

type sshActivationAssessment struct {
	live        sshLiveAccessConfigs
	owned       *sshOwnedPublication
	intent      sshFileImage
	target      string
	evidence    *sshFileImage // exact image pinned by the writer or read-only evidence observer
	issuance    *sshFileImage // independently bound durable challenge, never adopted implicitly
	observation *sshFileImage // exact bounded post-request kernel observation
	acceptance  *sshFileImage // live terminal writer or explicitly pinned recovery history only
}

func (a *sshActivationAssessment) recheck() error {
	if a.evidence != nil || a.issuance != nil || a.observation != nil || a.acceptance != nil {
		return recheckSSHAccessEvidence(a)
	}
	return recheckSSHActivation(a.owned, a.intent)
}

// An optional evidence image extends only this private observer's closed set.
// It never establishes that the original writer acknowledged durability.
func inspectSSHActivationAccessHistory(journal *sshJournal, approved, parser string, evidence, issuance *sshFileImage) (*sshActivationAssessment, error) {
	return inspectSSHActivationRecoveryHistory(journal, approved, parser, evidence, issuance, nil, false)
}

// A separate recovery approval binds an existing terminal image as opaque
// history. It grants no current access, consumption or completion authority.
// Ordinary access callers still pass nil and refuse an occupied terminal slot.
func inspectSSHActivationRecoveryHistory(journal *sshJournal, approved, parser string, evidence, issuance, acceptance *sshFileImage, historical bool) (*sshActivationAssessment, error) {
	if journal == nil || journal.retained != nil || !lowerDigest.MatchString(approved) || !lowerDigest.MatchString(parser) {
		return nil, ErrInventoryUnsafe
	}
	observation, err := readSSHActivationObservationImage(journal)
	if err != nil {
		return nil, err
	}
	records, err := observeSSHAcceptedRecordMembership(journal, true, evidence != nil, issuance != nil, observation != nil, acceptance != nil)
	if err != nil {
		return nil, err
	}
	if evidence != nil && records[sshAccessEvidenceName] != sshImageDigest(*evidence) {
		return nil, ErrInventoryChanged
	}
	if issuance != nil && records[sshAccessIssuanceName] != sshImageDigest(*issuance) {
		return nil, ErrInventoryChanged
	}
	if acceptance != nil && records[sshActivationAcceptedName] != sshImageDigest(*acceptance) {
		return nil, ErrInventoryChanged
	}
	image, err := readSSHPrivateChild(journal.directory, sshActivationIntentName, journal.uid, 2048)
	if err != nil || sshImageDigest(image) != records[sshActivationIntentName] {
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	var intent sshActivationIntent
	if err := json.Unmarshal(image.data, &intent); err != nil || intent.Schema != 1 || !lowerDigest.MatchString(intent.Target) {
		return nil, errors.Join(ErrInventoryUnsafe, err)
	}
	// The writer has one canonical encoding. Re-encoding rejects unknown,
	// duplicate, case-folded and omitted fields without repairing evidence.
	wire, err := json.Marshal(intent)
	if err != nil || !bytes.Equal(wire, image.data) {
		return nil, errors.Join(ErrInventoryUnsafe, err)
	}
	prepared, err := journal.read()
	if err != nil || prepared.PlanSHA256 != approved || prepared.ParserSHA256 != parser {
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	preparedDigest, err := sshActivationDigest(prepared)
	if err != nil {
		return nil, err
	}
	plan, err := recoverSSHPlan(journal, prepared, preparedDigest)
	if err != nil {
		return nil, err
	}
	if err := plan.selection.Authorize(plan.intent.Owner, plan.intent.Profile); err != nil {
		return nil, err
	}
	stage, err := sshMainStagePath(prepared.Transaction)
	if err != nil {
		return nil, err
	}
	current, err := stableSSHPublication(journal.root, journal.uid, stage)
	if err != nil {
		return nil, err
	}
	// This is the only activation-aware caller of the history-only matcher.
	// Exact membership above excludes rollback/retirement and incomplete files.
	history := current.forHistoricalRead(prepared, historical)
	position, err := matchSSHRecordedPublication(journal, prepared, history)
	if err != nil || position != (sshPublicationPosition{3, "complete"}) {
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	original := maps.Clone(records)
	delete(original, sshActivationIntentName)
	delete(original, sshAccessEvidenceName)
	delete(original, sshAccessIssuanceName)
	delete(original, sshActivationObservationName)
	delete(original, sshActivationAcceptedName)
	owned := &sshOwnedPublication{journal, prepared, plan, stage, current, original}
	originalPublication := *owned
	originalPublication.inventory = history
	expected, err := makeSSHActivationIntent(&originalPublication, intent.Target)
	if err != nil || intent != expected {
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	assessment := &sshActivationAssessment{owned: owned, intent: image, target: intent.Target, evidence: evidence, issuance: issuance, observation: observation, acceptance: acceptance}
	if observation != nil {
		if records[sshActivationObservationName] != sshImageDigest(*observation) {
			return nil, ErrInventoryChanged
		}
		if _, err := decodeSSHActivationObservation(&originalPublication, image, *observation); err != nil {
			return nil, err
		}
	}
	return assessment, assessment.recheck()
}

func assessSSHActivation(ctx context.Context, journal *sshJournal, approved, parser string,
	run sshParserRun, parserCheck func() error, observe sshEndpointObserver) (ActivationAssessment, error) {
	return withSSHActivationAccessAssessment(ctx, journal, approved, parser, run, parserCheck, observe, nil, nil, true, nil)
}

// The private action runs inside the original journal lock and inode guards.
// It may derive a request or record evidence, never establish activation proof.
func withSSHActivationAssessment(ctx context.Context, journal *sshJournal, approved, parser string,
	run sshParserRun, parserCheck func() error, observe sshEndpointObserver,
	action func(context.Context, *sshActivationAssessment, ActivationAssessment, func() error) error) (ActivationAssessment, error) {
	return withSSHActivationEvidenceAssessment(ctx, journal, approved, parser, run, parserCheck, observe, nil, action)
}

// The reader supplies an independently approved pinned image. Existing callers
// use nil and still refuse any occupied evidence slot on reopen.
func withSSHActivationEvidenceAssessment(ctx context.Context, journal *sshJournal, approved, parser string,
	run sshParserRun, parserCheck func() error, observe sshEndpointObserver, evidence *sshFileImage,
	action func(context.Context, *sshActivationAssessment, ActivationAssessment, func() error) error) (ActivationAssessment, error) {
	return withSSHActivationAccessAssessment(ctx, journal, approved, parser, run, parserCheck, observe, evidence, nil, false, action)
}

func withSSHActivationAccessAssessment(ctx context.Context, journal *sshJournal, approved, parser string,
	run sshParserRun, parserCheck func() error, observe sshEndpointObserver, evidence, issuance *sshFileImage, historical bool,
	action func(context.Context, *sshActivationAssessment, ActivationAssessment, func() error) error) (ActivationAssessment, error) {
	if ctx == nil || run == nil || parserCheck == nil || observe == nil {
		return ActivationAssessment{}, ErrInventoryUnsafe
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := errors.Join(ctx.Err(), parserCheck()); err != nil {
		return ActivationAssessment{}, err
	}
	a, err := inspectSSHActivationRecoveryHistory(journal, approved, parser, evidence, issuance, nil, historical)
	if err != nil {
		return ActivationAssessment{}, err
	}
	guard := func() error { return errors.Join(ctx.Err(), parserCheck(), a.recheck()) }
	if err := verifySSHRollbackCandidates(ctx, a.owned.plan, run, guard); err != nil {
		return ActivationAssessment{}, err
	}
	a.live = make(sshLiveAccessConfigs)
	if err := verifySSHCurrentPublication(ctx, a.owned.plan, a.live.capture(run), guard); err != nil {
		return ActivationAssessment{}, err
	}
	inventory, err := collectInventory(journal.root, journal.uid)
	if err := errors.Join(err, guard()); err != nil {
		return ActivationAssessment{}, err
	}
	endpoints, err := observeSSHEndpoints(ctx, inventory, parser, run, guard, observe)
	if err := errors.Join(err, guard()); err != nil {
		return ActivationAssessment{}, err
	}
	// An endpoint observation is current state, not continuity with the original
	// target or an acknowledgement of the recorded attempt. Keep false proof
	// fields even when the read-only observation itself succeeds.
	if endpoints.ConfigurationVerified || endpoints.RuntimeActivated || endpoints.AccessVerified ||
		endpoints.Listeners.ConfigurationVerified || endpoints.Listeners.RuntimeActivated || endpoints.Listeners.AccessVerified ||
		endpoints.Listeners.Process.ConfigurationVerified || endpoints.Listeners.Process.RuntimeActivated || endpoints.Listeners.Process.AccessVerified ||
		endpoints.Listeners.Process.Manager.RuntimeActivated || endpoints.Listeners.Process.Manager.AccessVerified {
		return ActivationAssessment{}, ErrInventoryUnsafe
	}
	summary := ActivationAssessment{Schema: 1, IntentSHA256: digestBytes(a.intent.data), TargetSHA256: a.target,
		IntentObserved: true, RecoveryRequired: true, Endpoints: endpoints, Publication: OwnedSummary{
			Schema: 1, PlanSHA256: approved, ParserSHA256: parser, Transaction: a.owned.prepared.Transaction,
			Profile: a.owned.plan.intent.Profile, ContextsVerified: len(a.owned.plan.intent.Contexts),
			OwnershipVerified: true, PublicationObserved: true, ParserVerified: true,
		}}
	if a.observation != nil {
		originalPublication := *a.owned
		originalPublication.inventory = originalPublication.inventory.forHistoricalRead(originalPublication.prepared, historical)
		record, err := decodeSSHActivationObservation(&originalPublication, a.intent, *a.observation)
		if err != nil {
			return ActivationAssessment{}, err
		}
		process, err := sshActivationDigest(endpoints.Listeners.Process)
		if err != nil || process != record.ProcessSummarySHA256 || endpoints.Listeners.SocketsSHA256 != record.AfterSocketsSHA256 {
			return ActivationAssessment{}, errors.Join(ErrInventoryChanged, err)
		}
		generation, err := sshActivationDigest([]string{"ssh-activated-runtime-generation-v1", process, record.AfterSocketsSHA256})
		if err != nil {
			return ActivationAssessment{}, err
		}
		summary.Schema, summary.ReloadObservationObserved = 2, true
		summary.ReloadObservationSHA256, summary.ReloadObservationImageSHA256 = digestBytes(a.observation.data), sshImageDigest(*a.observation)
		summary.RuntimeGenerationSHA256 = generation
	}
	if action != nil {
		actionGuard := guard
		if a.observation != nil {
			actionGuard = func() error {
				if err := guard(); err != nil {
					return err
				}
				current, err := observeSSHEndpoints(ctx, inventory, parser, run, guard, observe)
				if err != nil || !reflect.DeepEqual(current, endpoints) {
					return errors.Join(ErrInventoryChanged, err)
				}
				return a.live.recheck(ctx, a.owned.plan.intent.Contexts, run, guard)
			}
		}
		if err := action(ctx, a, summary, actionGuard); err != nil {
			return ActivationAssessment{}, err
		}
		if err := actionGuard(); err != nil {
			return ActivationAssessment{}, err
		}
	} else if err := a.live.recheck(ctx, a.owned.plan.intent.Contexts, run, guard); err != nil {
		// Read-only inspection has no publication guard to repeat this check.
		return ActivationAssessment{}, err
	}
	if err := guard(); err != nil {
		return ActivationAssessment{}, err
	}
	return summary, nil
}

// AssessSystemdActivation reopens a protected journal at fixed live paths and
// observes current systemd endpoints without signalling or authenticating. The
// independent original plan is required. No record is created, synced, cleared
// or adopted, even after an interrupted write. All errors return no summary.
func AssessSystemdActivation(approved string) (summary ActivationAssessment, err error) {
	defer func() {
		if err != nil {
			summary = ActivationAssessment{}
		}
	}()
	if os.Geteuid() != 0 || !lowerDigest.MatchString(approved) {
		return summary, fmt.Errorf("SSH activation assessment requires root and the original lowercase plan SHA-256")
	}
	root, err := os.Open("/")
	if err != nil {
		return summary, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	daemon, err := openSSHD(root, 0)
	if err != nil {
		return summary, err
	}
	defer func() { err = errors.Join(err, daemon.file.Close()) }()
	journal, err := openSSHJournal(root, 0)
	if err != nil {
		return summary, err
	}
	defer func() { err = errors.Join(err, journal.Close()) }()
	return assessSSHActivation(context.Background(), journal, approved, daemon.digest,
		daemon.run, func() error { return daemon.recheck(root, 0) }, observeSSHConfiguredListeners)
}
