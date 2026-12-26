//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"time"
)

// RecoveryAssessment observes a restored graph after a recorded reload intent.
// Record presence is not proof of durability, signal delivery, policy consumption
// or authenticated access. RecoveryRequired remains true even on success.
type RecoveryAssessment struct {
	Schema                       int             `json:"schema"`
	PlanSHA256                   string          `json:"plan_sha256"`
	RecoverySHA256               string          `json:"recovery_sha256"`
	Transaction                  string          `json:"transaction"`
	ReloadIntentSHA256           string          `json:"reload_intent_sha256"`
	RecordedTargetSHA256         string          `json:"recorded_target_sha256"`
	RestoredSHA256               string          `json:"restored_sha256"`
	ConfigurationRestored        bool            `json:"configuration_restored"`
	ParserVerified               bool            `json:"parser_verified"`
	ReloadIntentObserved         bool            `json:"reload_intent_observed"`
	RecoveryRequired             bool            `json:"recovery_required"`
	RuntimeActivated             bool            `json:"runtime_activated"`
	AccessVerified               bool            `json:"access_verified"`
	Endpoints                    EndpointSummary `json:"endpoints"`
	ReloadObservationObserved    bool            `json:"reload_observation_observed,omitempty"`
	ReloadObservationSHA256      string          `json:"reload_observation_sha256,omitempty"`
	ReloadObservationImageSHA256 string          `json:"reload_observation_image_sha256,omitempty"`
	RuntimeGenerationSHA256      string          `json:"runtime_generation_sha256,omitempty"`
}

// Keep the existing writer's exact field order and encoding. The read-only
// observer must accept existing canonical records without migrating history.
type sshRuntimeRecoveryReload struct {
	Schema   int    `json:"schema"`
	Recovery string `json:"recovery_sha256"`
	Restored string `json:"restored_sha256"`
	Target   string `json:"target_sha256"`
}

func assessSSHRuntimeRecovery(ctx context.Context, journal *sshJournal, original, recovery, parser string,
	run sshParserRun, parserCheck func() error, observe sshEndpointObserver) (RecoveryAssessment, error) {
	return readSSHRestoredAccessAssessment(ctx, journal, original, recovery, parser, run, parserCheck, observe, nil, nil, true, nil)
}

type sshRestoredAccessAssessment struct {
	live       sshLiveAccessConfigs
	journal    *sshJournal
	plan       migrationPlan
	records    map[string]string
	issuance   *sshFileImage
	evidence   *sshFileImage
	acceptance *sshFileImage
	// Only immutable restoration-history resynchronization may use this fence.
	// It retains exact file, configuration, build and authority custody without
	// repeating a live endpoint observation for each descriptor synchronization.
	synchronizationGuard func() error
}

func withSSHRestoredAccessAssessment(ctx context.Context, journal *sshJournal, original, recovery, parser string,
	run sshParserRun, parserCheck func() error, observe sshEndpointObserver, issuance, evidence *sshFileImage,
	action func(*sshRestoredAccessAssessment, RecoveryAssessment, func() error) error) (RecoveryAssessment, error) {
	return readSSHRestoredAccessAssessment(ctx, journal, original, recovery, parser, run, parserCheck, observe, issuance, evidence, false, action)
}

func readSSHRestoredAccessAssessment(ctx context.Context, journal *sshJournal, original, recovery, parser string,
	run sshParserRun, parserCheck func() error, observe sshEndpointObserver, issuance, evidence *sshFileImage,
	historical bool, action func(*sshRestoredAccessAssessment, RecoveryAssessment, func() error) error) (RecoveryAssessment, error) {
	if err := validSSHRecoveryRequest(ctx, original, recovery, true); err != nil {
		return RecoveryAssessment{}, err
	}
	if journal == nil || journal.retained != nil || !lowerDigest.MatchString(parser) || run == nil || parserCheck == nil || observe == nil {
		return RecoveryAssessment{}, ErrInventoryUnsafe
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := errors.Join(ctx.Err(), parserCheck()); err != nil {
		return RecoveryAssessment{}, err
	}
	records, err := observeSSHRuntimeRecoveryRecordsWithAccess(journal, issuance, evidence)
	if err != nil {
		return RecoveryAssessment{}, err
	}
	wire, err := journal.readRecord(sshRuntimeRecoveryName)
	if err != nil {
		return RecoveryAssessment{}, err
	}
	var intent sshRuntimeRecoveryIntent
	if err := json.Unmarshal(wire, &intent); err != nil {
		return RecoveryAssessment{}, ErrInventoryUnsafe
	}
	canonical, err := json.Marshal(intent)
	if err != nil || !bytes.Equal(wire, canonical) {
		return RecoveryAssessment{}, errors.Join(ErrInventoryChanged, err)
	}
	prepared, plan, err := validateSSHRuntimeRecovery(journal, intent, original, parser, records)
	if err != nil {
		return RecoveryAssessment{}, err
	}
	// No missing completion, extra phase or original record may be inferred
	// from matching live files. Require the full recorded inverse transition.
	expectedRecords := len(intent.Records) + 6 + sshRecoveryBindingCount(records)
	if _, present := records[sshRuntimeRecoveryObservationName]; present {
		expectedRecords++
	}
	if len(records) != expectedRecords {
		return RecoveryAssessment{}, ErrInventoryChanged
	}
	current, err := stableSSHRollback(journal, prepared.Transaction)
	if err != nil {
		return RecoveryAssessment{}, err
	}
	preparedDigest, err := sshActivationDigest(prepared)
	if err != nil {
		return RecoveryAssessment{}, err
	}
	start := sshRollbackStart{1, prepared.Transaction, preparedDigest, 3, intent.Before}
	authority, err := sealedSSHRecoveryApproval(journal, prepared, intent, records, digestBytes(wire))
	if err != nil || authority.Digest != recovery || (authority.Selection != "" && authority.Selection != current.SelectionGeneration) {
		return RecoveryAssessment{}, errors.Join(ErrInventoryChanged, err)
	}
	intent.Target = authority.Target
	boundLegacy := records[sshLegacyResumeName] != "" || records[sshBootTargetName] != ""
	history := current.forHistoricalRead(prepared, (historical || boundLegacy) && intent.Before.SelectionGeneration == "")
	position, _, err := matchSSHRecordedRollback(journal, prepared, start, history, sshRuntimeRecoveryPhase)
	if err != nil || position != (sshPublicationPosition{2, "complete"}) ||
		!matchesSSHRecovery(current, MainPath, prepared.MainBefore) || current.Nodes[DropInPath] != (sshStoredStamp{}) {
		return RecoveryAssessment{}, errors.Join(ErrInventoryChanged, err)
	}
	restored, err := sshActivationDigest(history)
	if err != nil {
		return RecoveryAssessment{}, err
	}
	reloadWire, err := journal.readRecord(sshRuntimeRecoveryReloadName)
	if err != nil {
		return RecoveryAssessment{}, err
	}
	want, err := json.Marshal(sshRuntimeRecoveryReload{1, recovery, restored, intent.Target})
	if err != nil || !bytes.Equal(reloadWire, want) {
		return RecoveryAssessment{}, errors.Join(ErrInventoryChanged, err)
	}
	observation, observationImage, err := readSSHRuntimeRecoveryObservation(journal, intent, recovery, restored, reloadWire)
	if err != nil {
		return RecoveryAssessment{}, err
	}
	if observationImage != nil && records[sshRuntimeRecoveryObservationName] != sshImageDigest(*observationImage) {
		return RecoveryAssessment{}, ErrInventoryChanged
	}
	a := &sshRestoredAccessAssessment{journal: journal, plan: plan, records: records, issuance: issuance, evidence: evidence}
	baseFence := func() error {
		if err := errors.Join(ctx.Err(), parserCheck()); err != nil {
			return err
		}
		currentRecords, err := observeSSHRuntimeRecoveryRecordsWithTerminal(journal, a.issuance, a.evidence, a.acceptance)
		if err != nil || !reflect.DeepEqual(currentRecords, a.records) {
			return errors.Join(ErrInventoryChanged, err)
		}
		return ctx.Err()
	}
	guard := sshRollbackInventoryGuard(ctx, journal, prepared.Transaction, current, parserCheck, baseFence)
	a.synchronizationGuard = guard
	if err := verifySSHRollbackCandidates(ctx, plan, run, guard); err != nil {
		return RecoveryAssessment{}, err
	}
	a.live = make(sshLiveAccessConfigs)
	if err := verifySSHOriginal(ctx, plan, a.live.capture(run), guard); err != nil {
		return RecoveryAssessment{}, err
	}
	inventory, err := collectInventory(journal.root, journal.uid)
	if err := errors.Join(err, guard()); err != nil {
		return RecoveryAssessment{}, err
	}
	endpoints, err := observeSSHEndpoints(ctx, inventory, parser, run, guard, observe)
	if err := errors.Join(err, guard()); err != nil {
		return RecoveryAssessment{}, err
	}
	if endpoints.ConfigurationVerified || endpoints.RuntimeActivated || endpoints.AccessVerified ||
		endpoints.Listeners.ConfigurationVerified || endpoints.Listeners.RuntimeActivated || endpoints.Listeners.AccessVerified ||
		endpoints.Listeners.Process.ConfigurationVerified || endpoints.Listeners.Process.RuntimeActivated || endpoints.Listeners.Process.AccessVerified ||
		endpoints.Listeners.Process.Manager.RuntimeActivated || endpoints.Listeners.Process.Manager.AccessVerified {
		return RecoveryAssessment{}, ErrInventoryUnsafe
	}
	summary := RecoveryAssessment{Schema: 1, PlanSHA256: original, RecoverySHA256: recovery, Transaction: prepared.Transaction,
		ReloadIntentSHA256: digestBytes(reloadWire), RecordedTargetSHA256: intent.Target, RestoredSHA256: restored,
		ConfigurationRestored: true, ParserVerified: true, ReloadIntentObserved: true, RecoveryRequired: true, Endpoints: endpoints}
	if observationImage != nil {
		process, err := sshActivationDigest(endpoints.Listeners.Process)
		if err != nil || process != observation.ProcessSummarySHA256 || endpoints.Listeners.SocketsSHA256 != observation.AfterSocketsSHA256 {
			return RecoveryAssessment{}, errors.Join(ErrInventoryChanged, err)
		}
		generation, err := sshActivationDigest([]string{"ssh-restored-runtime-generation-v1", process, observation.AfterSocketsSHA256})
		if err != nil {
			return RecoveryAssessment{}, err
		}
		summary.Schema = 2
		summary.ReloadObservationObserved = true
		summary.ReloadObservationSHA256 = digestBytes(observationImage.data)
		summary.ReloadObservationImageSHA256 = sshImageDigest(*observationImage)
		summary.RuntimeGenerationSHA256 = generation
	}
	if action != nil {
		// Re-observe endpoints at each publication boundary. The observer gets
		// only the base file/parser guard, never this enclosing action guard.
		// Snapshot equality is a drift fence, not causal policy consumption.
		actionGuard := func() error {
			if err := guard(); err != nil {
				return err
			}
			observed, err := observeSSHEndpoints(ctx, inventory, parser, run, guard, observe)
			if err != nil || !reflect.DeepEqual(observed, endpoints) {
				return errors.Join(ErrInventoryChanged, err)
			}
			return a.live.recheck(ctx, plan.intent.Contexts, run, guard)
		}
		if err := action(a, summary, actionGuard); err != nil {
			return RecoveryAssessment{}, err
		}
		if err := actionGuard(); err != nil {
			return RecoveryAssessment{}, err
		}
	} else if err := a.live.recheck(ctx, plan.intent.Contexts, run, guard); err != nil {
		// Read-only inspection has no publication guard to repeat this check.
		return RecoveryAssessment{}, err
	}
	if err := guard(); err != nil {
		return RecoveryAssessment{}, err
	}
	return summary, nil
}

// AssessSystemdRecovery reopens existing fixed-path history without changing
// files, repairing synchronization, sending signals or attempting authentication.
func AssessSystemdRecovery(ctx context.Context, original, recovery string) (RecoveryAssessment, error) {
	if err := validSSHRecoveryRequest(ctx, original, recovery, true); err != nil {
		return RecoveryAssessment{}, err
	}
	if os.Geteuid() != 0 {
		return RecoveryAssessment{}, fmt.Errorf("SSH restoration assessment requires root")
	}
	return assessSSHRecoverySession(ctx, original, recovery, openSSHRecoverySession, observeSSHConfiguredListeners)
}

func assessSSHRecoverySession(ctx context.Context, original, recovery string,
	open func(context.Context) (*sshRecoverySession, error), observe sshEndpointObserver) (summary RecoveryAssessment, err error) {
	defer func() {
		if err != nil {
			summary = RecoveryAssessment{}
		}
	}()
	if err := validSSHRecoveryRequest(ctx, original, recovery, true); err != nil {
		return summary, err
	}
	if open == nil || observe == nil {
		return summary, ErrInventoryUnsafe
	}
	session, openErr := open(ctx)
	if session != nil && session.close != nil {
		defer func() { err = errors.Join(err, session.close()) }()
	}
	if openErr != nil {
		return summary, openErr
	}
	if session == nil || session.close == nil {
		return summary, ErrInventoryUnsafe
	}
	return assessSSHRuntimeRecovery(ctx, session.journal, original, recovery, session.parser, session.run, session.check, observe)
}
