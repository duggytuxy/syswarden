//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"time"

	"golang.org/x/sys/unix"
)

const (
	sshRuntimeRecoveryName       = "runtime-recovery-intent.json"
	sshRuntimeRecoveryReloadName = "runtime-recovery-reload.json"
	sshRuntimeRecoveryDomain     = "syswarden-ssh-restore-original-v1"
)

type sshRuntimeRecoveryIntent struct {
	Schema      int                `json:"schema"`
	Domain      string             `json:"domain"`
	Transaction string             `json:"transaction"`
	Plan        string             `json:"plan_sha256"`
	Parser      string             `json:"parser_sha256"`
	Target      string             `json:"target_sha256"`
	Records     map[string]string  `json:"original_records"`
	Before      sshStoredInventory `json:"before"`
}

// These observations never assert loaded policy, authenticated access or
// completed recovery. Even a successful restoring request keeps the fence.
type sshRuntimeRecoveryResult struct {
	Transaction                  string
	RecoverySHA256               string
	IntentDurable                bool
	ConfigurationRestored        bool
	RequestReturned              bool
	ReloadObservationDurable     bool
	ReloadObservationSHA256      string
	ReloadObservationImageSHA256 string
	RecoveryRequired             bool
}

func sshRuntimeRecoveryPhase(step int, done bool) string {
	suffix := "intent"
	if done {
		suffix = "complete"
	}
	return fmt.Sprintf("runtime-recovery-%02d-%s.json", step, suffix)
}

// Only original activation history and this operation's fixed phase names are
// accepted. Every record is pinned by inode, bytes, metadata and attributes.
func observeSSHRuntimeRecoveryRecords(journal *sshJournal) (map[string]string, error) {
	return observeSSHRuntimeRecoveryRecordsWithAccess(journal, nil, nil)
}

// New purpose records require explicit pinned images. They never enter the
// original recovery history digest or widen the ordinary recovery observer.
func observeSSHRuntimeRecoveryRecordsWithAccess(journal *sshJournal, issuance, evidence *sshFileImage) (map[string]string, error) {
	return observeSSHRuntimeRecoveryRecordsWithTerminal(journal, issuance, evidence, nil)
}

func observeSSHRuntimeRecoveryRecordsWithTerminal(journal *sshJournal, issuance, evidence, accepted *sshFileImage) (map[string]string, error) {
	if journal == nil {
		return nil, ErrInventoryUnsafe
	}
	if accepted != nil && (issuance == nil || evidence == nil) {
		return nil, ErrInventoryUnsafe
	}
	if evidence != nil && issuance == nil {
		return nil, ErrInventoryUnsafe
	}
	limit := 23 // Three fixed bindings may extend a V3 recovery.
	if accepted != nil {
		limit++
	}
	if issuance != nil {
		limit++
	}
	if evidence != nil {
		limit++
	}
	previous := map[string]string{}
	if journal.generation != nil {
		previous = maps.Clone(journal.generation.intent.Previous)
		if journal.generation.image != nil {
			previous[sshRestorationGenerationName(journal.generation.intent.Generation, "intent")] = sshImageDigest(*journal.generation.image)
		}
		limit += len(previous)
		if limit > 26+4*maxSSHRestorationGenerations {
			return nil, ErrInventoryBounds
		}
	}
	if err := journal.recheck(); err != nil {
		return nil, err
	}
	names, err := sshDirectoryNames(journal.directory, limit)
	if err != nil {
		return nil, err
	}
	records := make(map[string]string, len(names))
	allowed := map[string]bool{sshMarkerName: true, sshPreparedRecord: true,
		sshActivationAcceptedName: true, sshActivationIntentName: true, sshAccessEvidenceName: true, sshAccessIssuanceName: true, sshActivationObservationName: true,
		sshRuntimeRecoveryName: true, sshLegacyResumeName: true, sshBootWitnessName: true, sshBootTargetName: true, sshRuntimeRecoveryReloadName: true, sshRuntimeRecoveryObservationName: true}
	for step := 1; step <= 3; step++ {
		allowed[sshPublicationName(step, false)], allowed[sshPublicationName(step, true)] = true, true
	}
	for step := 1; step <= 2; step++ {
		allowed[sshRuntimeRecoveryPhase(step, false)], allowed[sshRuntimeRecoveryPhase(step, true)] = true, true
	}
	if issuance != nil {
		allowed[sshRestorationRecordName(journal, sshRestoredAccessIssuanceName)] = true
	}
	if evidence != nil {
		allowed[sshRestorationRecordName(journal, sshRestoredAccessEvidenceName)] = true
	}
	if accepted != nil {
		allowed[sshRestorationRecordName(journal, sshRestorationAcceptedName)] = true
	}
	for name := range previous {
		if !sshRestorationExchangeRecord(name) || allowed[name] {
			return nil, ErrInventoryUnsafe
		}
		allowed[name] = true
	}
	for _, name := range names {
		if !allowed[name] {
			return nil, ErrInventoryUnsafe
		}
		image, err := readSSHPrivateChild(journal.directory, name, journal.uid, maxSSHJournalBytes)
		if err != nil {
			return nil, err
		}
		records[name] = sshImageDigest(image)
	}
	for name, expected := range previous {
		if records[name] != expected {
			return nil, ErrInventoryChanged
		}
		delete(records, name)
	}
	for name, expected := range map[string]*sshFileImage{sshRestoredAccessIssuanceName: issuance, sshRestoredAccessEvidenceName: evidence, sshRestorationAcceptedName: accepted} {
		name = sshRestorationRecordName(journal, name)
		if expected != nil && records[name] != sshImageDigest(*expected) {
			return nil, ErrInventoryChanged
		}
		delete(records, name)
	}
	if journal.generation != nil && journal.generation.image != nil {
		digest, err := sshActivationDigest(records)
		if err != nil || digest != journal.generation.intent.BaseRecords {
			return nil, errors.Join(ErrInventoryChanged, err)
		}
	}
	return records, journal.recheck()
}

func recheckSSHRuntimeRecoveryRecords(journal *sshJournal, expected map[string]string) error {
	current, err := observeSSHRuntimeRecoveryRecords(journal)
	if err != nil || !reflect.DeepEqual(current, expected) {
		return errors.Join(ErrInventoryChanged, err)
	}
	return nil
}

// Reconstruct only the sealed original publication. The stored baseline is
// independently bound by recovery approval, never inferred from current files.
func validateSSHRuntimeRecovery(journal *sshJournal, intent sshRuntimeRecoveryIntent, original, parser string,
	records map[string]string) (sshPreparation, migrationPlan, error) {
	return validateSSHRuntimeRecoveryHistory(journal, intent, original, parser, records, false)
}

// Only a freshly reconstructed, unrecorded recovery can lack its new target.
// Recorded intents and every downstream reader keep strict target validation.
func validateSSHRuntimeRecoveryHistory(journal *sshJournal, intent sshRuntimeRecoveryIntent, original, parser string,
	records map[string]string, unboundFresh bool) (sshPreparation, migrationPlan, error) {
	fail := func(err error) (sshPreparation, migrationPlan, error) {
		return sshPreparation{}, migrationPlan{}, errors.Join(ErrInventoryChanged, err)
	}
	validTarget := lowerDigest.MatchString(intent.Target)
	if unboundFresh {
		validTarget = intent.Target == "" && records[sshRuntimeRecoveryName] == "" && records[sshRuntimeRecoveryReloadName] == "" && records[sshRuntimeRecoveryObservationName] == ""
		for step := 1; step <= 2; step++ {
			validTarget = validTarget && records[sshRuntimeRecoveryPhase(step, false)] == "" && records[sshRuntimeRecoveryPhase(step, true)] == ""
		}
	}
	if intent.Schema != 1 || intent.Domain != sshRuntimeRecoveryDomain || intent.Plan != original ||
		intent.Parser != parser || !validTarget {
		return fail(ErrInventoryUnsafe)
	}
	expected := map[string]bool{sshMarkerName: true, sshPreparedRecord: true, sshActivationIntentName: true}
	for step := 1; step <= 3; step++ {
		expected[sshPublicationName(step, false)], expected[sshPublicationName(step, true)] = true, true
	}
	if _, exists := intent.Records[sshAccessEvidenceName]; exists {
		expected[sshAccessEvidenceName] = true
	}
	if _, exists := intent.Records[sshAccessIssuanceName]; exists {
		expected[sshAccessIssuanceName] = true
	}
	if _, exists := intent.Records[sshActivationObservationName]; exists {
		expected[sshActivationObservationName] = true
	}
	if _, exists := intent.Records[sshActivationAcceptedName]; exists {
		expected[sshActivationAcceptedName] = true
	}

	if len(intent.Records) != len(expected) {
		return fail(ErrInventoryUnsafe)
	}
	for name := range records {
		if (name == sshLegacyResumeName && intent.Before.SelectionGeneration == "" || name == sshBootWitnessName || name == sshBootTargetName) && records[sshRuntimeRecoveryName] != "" {
			continue
		}
		if name == sshRuntimeRecoveryName || name == sshRuntimeRecoveryReloadName || name == sshRuntimeRecoveryObservationName ||
			name == sshRuntimeRecoveryPhase(1, false) || name == sshRuntimeRecoveryPhase(1, true) ||
			name == sshRuntimeRecoveryPhase(2, false) || name == sshRuntimeRecoveryPhase(2, true) {
			continue
		}
		if !expected[name] {
			return fail(ErrInventoryChanged)
		}
	}
	for name := range expected {
		if !lowerDigest.MatchString(intent.Records[name]) || records[name] != intent.Records[name] {
			return fail(ErrInventoryChanged)
		}
	}
	prepared, err := journal.read()
	if err != nil || prepared.Transaction != intent.Transaction || prepared.PlanSHA256 != original || prepared.ParserSHA256 != parser {
		return fail(err)
	}
	digest, err := sshActivationDigest(prepared)
	if err != nil {
		return fail(err)
	}
	plan, err := recoverSSHPlan(journal, prepared, digest)
	if err != nil {
		return fail(err)
	}
	if err := plan.selection.Authorize(plan.intent.Owner, plan.intent.Profile); err != nil {
		return fail(err)
	}
	if err := intent.Before.validate(); err != nil {
		return fail(err)
	}
	dropStage, err := sshDropStagePath(prepared.Transaction)
	if err != nil || intent.Before.Nodes[dropStage] != (sshStoredStamp{}) {
		return fail(err)
	}
	if prepared.Schema == 2 && intent.Before.SelectionGeneration != prepared.SelectionGeneration {
		return fail(ErrInventoryChanged)
	}
	// The historical activation commits to exactly the inventory its writer
	// observed. A fresh inverse separately commits to the live generation.
	baseline := intent.Before.forHistoricalRead(prepared, true)
	baseline.Nodes = maps.Clone(baseline.Nodes)
	delete(baseline.Nodes, dropStage)
	position, err := matchSSHRecordedPublication(journal, prepared, baseline)
	if err != nil || position != (sshPublicationPosition{3, "complete"}) {
		return fail(err)
	}
	wire, err := journal.readRecord(sshActivationIntentName)
	if err != nil {
		return fail(err)
	}
	var activation sshActivationIntent
	if err := json.Unmarshal(wire, &activation); err != nil || !lowerDigest.MatchString(activation.Target) {
		return fail(err)
	}
	stage, err := sshMainStagePath(prepared.Transaction)
	if err != nil {
		return fail(err)
	}
	originalRecords := maps.Clone(intent.Records)
	delete(originalRecords, sshActivationIntentName)
	delete(originalRecords, sshAccessEvidenceName)
	delete(originalRecords, sshAccessIssuanceName)
	delete(originalRecords, sshActivationObservationName)
	delete(originalRecords, sshActivationAcceptedName)
	owned := &sshOwnedPublication{journal, prepared, plan, stage, baseline, originalRecords}
	wanted, err := makeSSHActivationIntent(owned, activation.Target)
	if err != nil || wanted != activation {
		return fail(err)
	}
	canonical, err := json.Marshal(wanted)
	if err != nil || !bytes.Equal(wire, canonical) {
		return fail(err)
	}
	return prepared, plan, nil
}

// Internal engine reached by the root-only original-restoration adapter.
// No installer or forward activation is enabled. Empty recoveryApproval means
// inspection only. Application
// requires its separate digest, never just the original migration approval.
// A partial inverse can resume only with exactly the same history and target.
// A reload intent always prohibits replay, even if dispatch may not have run.
func recoverSSHActivatedConfiguration(ctx context.Context, journal *sshJournal, original, parser, recoveryApproval string,
	run sshParserRun, parserCheck func() error, bind sshRecoveryBind, ops sshPublicationOps) (result sshRuntimeRecoveryResult, err error) {
	return recoverSSHWithBootReview(ctx, journal, original, parser, recoveryApproval, run, parserCheck, bind, ops, nil)
}

func recoverSSHWithBootReview(ctx context.Context, journal *sshJournal, original, parser, recoveryApproval string,
	run sshParserRun, parserCheck func() error, bind sshRecoveryBind, ops sshPublicationOps, bootRequest *sshRecoveryBootRequest) (result sshRuntimeRecoveryResult, err error) {
	if ctx == nil || journal == nil || journal.retained != nil || run == nil || parserCheck == nil || bind == nil ||
		ops.sync == nil || ops.rename == nil || !lowerDigest.MatchString(original) || !lowerDigest.MatchString(parser) ||
		(recoveryApproval != "" && !lowerDigest.MatchString(recoveryApproval)) {
		return result, ErrInventoryUnsafe
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := errors.Join(ctx.Err(), parserCheck()); err != nil {
		return result, err
	}
	sealed, err := journal.read()
	if err != nil {
		return result, err
	}
	records, err := observeSSHRuntimeRecoveryRecords(journal)
	if err != nil {
		return result, err
	}
	if records[sshRuntimeRecoveryReloadName] != "" || records[sshRuntimeRecoveryObservationName] != "" {
		return result, errors.New("SSH restoring reload may have been requested; retain history and obtain fresh runtime and access evidence before another operation")
	}
	var intent sshRuntimeRecoveryIntent
	fresh := records[sshRuntimeRecoveryName] == ""
	if bootRequest != nil && (fresh || sealed.Schema != 1) {
		return result, errors.New("boot authorization requires an already recorded V3 restoration intent")
	}
	if fresh {
		var evidence *sshFileImage
		if _, exists := records[sshAccessEvidenceName]; exists {
			image, err := readSSHPrivateChild(journal.directory, sshAccessEvidenceName, journal.uid, maxSSHAccessEvidenceBytes)
			if err != nil {
				return result, err
			}
			evidence = &image // Preserve it; it cannot authorize recovery or access.
		}
		var issuance *sshFileImage
		if _, exists := records[sshAccessIssuanceName]; exists {
			image, err := readSSHPrivateChild(journal.directory, sshAccessIssuanceName, journal.uid, maxSSHAccessIssuanceBytes)
			if err != nil {
				return result, err
			}
			issuance = &image // Preserve opaque history even after expiry or revocation.
		}
		var acceptance *sshFileImage
		if _, exists := records[sshActivationAcceptedName]; exists {
			image, err := readSSHPrivateChild(journal.directory, sshActivationAcceptedName, journal.uid, maxSSHJournalBytes)
			if err != nil {
				return result, err
			}
			acceptance = &image // Historical acceptance never authorizes this restoration.
		}
		a, err := inspectSSHActivationRecoveryHistory(journal, original, parser, evidence, issuance, acceptance, sealed.Schema == 1)
		if err != nil {
			return result, err
		}
		before, err := stableSSHRollback(journal, a.owned.prepared.Transaction)
		if err != nil {
			return result, err
		}
		intent = sshRuntimeRecoveryIntent{1, sshRuntimeRecoveryDomain, a.owned.prepared.Transaction, original, parser, "", maps.Clone(records), before}
	} else {
		wire, err := journal.readRecord(sshRuntimeRecoveryName)
		if err != nil {
			return result, err
		}
		if err := json.Unmarshal(wire, &intent); err != nil {
			return result, ErrInventoryUnsafe
		}
		canonical, err := json.Marshal(intent)
		if err != nil || !bytes.Equal(wire, canonical) {
			return result, ErrInventoryUnsafe
		}
	}
	current, err := stableSSHRollback(journal, intent.Transaction)
	if err != nil {
		return result, err
	}
	prepared, plan, err := validateSSHRuntimeRecoveryHistory(journal, intent, original, parser, records, fresh)
	if err != nil {
		return result, err
	}
	digest, err := sshActivationDigest(prepared)
	if err != nil {
		return result, err
	}
	start := sshRollbackStart{1, prepared.Transaction, digest, 3, intent.Before}
	unboundInverse := prepared.Schema == 1 && intent.Before.SelectionGeneration == ""
	if !lowerDigest.MatchString(current.SelectionGeneration) || (unboundInverse && fresh) {
		return result, ErrInventoryUnsafe
	}
	history := current.forHistoricalRead(prepared, unboundInverse)
	position, _, err := matchSSHRecordedRollback(journal, prepared, start, history, sshRuntimeRecoveryPhase)
	if err != nil {
		return result, err
	}
	// A fresh target is independently approved, not equated with the historical
	// activation target. Before resume, its original socket generation must hold.
	var expectedBoot string
	baseFence := func() error {
		if expectedBoot != "" {
			boot, err := sshRecoveryBootID()
			if err != nil || boot != expectedBoot {
				return errors.Join(ErrInventoryChanged, err)
			}
		}
		return errors.Join(ctx.Err(), parserCheck(), recheckSSHRuntimeRecoveryRecords(journal, records))
	}
	guard := sshRollbackInventoryGuard(ctx, journal, intent.Transaction, current, parserCheck, baseFence)
	// Reconstruct the approved published policy only after validating history
	// and the exact live inverse phase. No production process is opened before
	// all candidate graphs and this phase's parser values have been checked.
	if err := errors.Join(verifySSHRollbackCandidates(ctx, plan, run, guard), checkSSHRollbackBudget(current, prepared), guard()); err != nil {
		return result, err
	}
	anchor, err := prepareSSHRecoveryPolicyAnchor(ctx, plan, parser, position, run, guard)
	if err != nil {
		return result, err
	}
	lease, bindErr := bind(ctx, guard, anchor)
	if lease != nil {
		defer func() { err = errors.Join(err, lease.Close()) }()
	}
	if err := errors.Join(bindErr, guard()); err != nil {
		return result, err
	}
	if lease == nil || !lowerDigest.MatchString(lease.identity()) {
		return result, ErrInventoryUnsafe
	}
	if fresh {
		intent.Target = lease.identity()
	}
	if _, _, err := validateSSHRuntimeRecovery(journal, intent, original, parser, records); err != nil {
		return result, err
	}
	originalIntent, err := sshActivationDigest(intent)
	if err != nil {
		return result, err
	}
	if bootRequest != nil {
		return result, bootRequest.inspect(ctx, journal, prepared, intent, originalIntent, records, current, position, lease, guard)
	}
	authority, err := sealedSSHRecoveryApproval(journal, prepared, intent, records, originalIntent)
	if err != nil {
		return result, err
	}
	if authority.Selection != "" && authority.Selection != current.SelectionGeneration {
		return result, ErrInventoryChanged
	}
	if authority.Witness != nil && position.Step == authority.Witness.Step && position.State == authority.Witness.State {
		graph, err := sshActivationDigest(current)
		if err != nil || graph != authority.Witness.Inventory {
			return result, errors.Join(ErrInventoryChanged, err)
		}
	}
	expectedBoot = authority.Boot
	if authority.Target != lease.identity() {
		return result, errors.Join(errors.New("the recorded SSH recovery target changed. A new boot needs its preexisting witness and a separately approved target"), ErrInventoryChanged)
	}
	// The sealed original remains unchanged. Reload records name the separately
	// authorized target after verification of the full immutable extension.
	intent.Target = authority.Target
	fence := func() error {
		if lease.identity() != intent.Target {
			return ErrInventoryChanged
		}
		return errors.Join(baseFence(), lease.check())
	}
	guard = sshRollbackInventoryGuard(ctx, journal, intent.Transaction, current, parserCheck, fence)
	if err := guard(); err != nil {
		return result, err
	}
	recoveryDigest := authority.Digest
	var binding sshLegacyResume
	needsLegacyApproval := unboundInverse && records[sshBootTargetName] == ""
	if needsLegacyApproval {
		binding, recoveryDigest, err = inspectSSHLegacyResume(journal, records, current.SelectionGeneration, originalIntent)
		if err != nil {
			return result, err
		}
	}
	if recoveryApproval == "" {
		return sshRuntimeRecoveryResult{Transaction: intent.Transaction, RecoverySHA256: recoveryDigest, RecoveryRequired: true}, nil
	}
	if recoveryApproval != recoveryDigest {
		return result, errors.New("SSH recovery inputs no longer match the separately approved restore-original plan")
	}
	result.Transaction, result.RecoverySHA256, result.RecoveryRequired = intent.Transaction, recoveryDigest, true
	defer func() { journal.poisoned = true }()
	write := func(name string, value any) error {
		if err := guard(); err != nil {
			return err
		}
		wire, err := json.Marshal(value)
		if err != nil {
			return err
		}
		image, err := journal.writeRecordImage(name, wire)
		if err != nil {
			return err
		}
		records[name] = sshImageDigest(image)
		return guard()
	}
	if fresh {
		if err := write(sshRuntimeRecoveryName, intent); err != nil {
			return result, err
		}
	}
	if needsLegacyApproval && records[sshLegacyResumeName] == "" {
		if err := write(sshLegacyResumeName, binding); err != nil {
			return result, err
		}
	}
	// Repair durability explicitly on resume before another inode transition.
	if err := syncSSHRollbackGuarded(ctx, journal, intent.Transaction, current, parserCheck, ops, fence); err != nil {
		return result, err
	}
	result.IntentDurable = true
	next := position.Step + 1
	if position.State == "before" || position.State == "after" {
		next = position.Step
	}
	for step := next; step <= 2; step++ {
		phase, readErr := journal.readSSHPhaseWithSelection(sshRuntimeRecoveryPhase(step, false), step, false, prepared, digest, intent.Before.SelectionGeneration)
		if errors.Is(readErr, unix.ENOENT) {
			phase = sshPublicationRecord{1, prepared.Transaction, digest, step, current.forHistoricalRead(prepared, unboundInverse), nil}
			if err := write(sshRuntimeRecoveryPhase(step, false), phase); err != nil {
				return result, err
			}
		} else if readErr != nil {
			return result, readErr
		}
		// Old partial phases retain their original canonical encoding. Compare
		// and execute using the independently approved generation throughout.
		livePhase := phase
		if unboundInverse {
			livePhase.Before.SelectionGeneration = current.SelectionGeneration
		}
		if reflect.DeepEqual(livePhase.Before, current) {
			current, err = executeSSHRollbackGuarded(ctx, journal, livePhase, prepared, 3, parserCheck, ops, fence)
			if err != nil {
				return result, err
			}
		} else if err := checkSSHRollbackTransition(livePhase.Before, current, prepared, 3, step); err != nil {
			return result, err
		}
		guard = sshRollbackInventoryGuard(ctx, journal, intent.Transaction, current, parserCheck, fence)
		if err := syncSSHRollbackGuarded(ctx, journal, intent.Transaction, current, parserCheck, ops, fence); err != nil {
			return result, err
		}
		after := current.forHistoricalRead(prepared, unboundInverse)
		phase.After = &after
		if err := write(sshRuntimeRecoveryPhase(step, true), phase); err != nil {
			return result, err
		}
	}
	if !matchesSSHRecovery(current, MainPath, prepared.MainBefore) || current.Nodes[DropInPath] != (sshStoredStamp{}) {
		return result, ErrInventoryChanged
	}
	if err := verifySSHOriginal(ctx, plan, run, guard); err != nil {
		return result, err
	}
	result.ConfigurationRestored = true
	restored, err := sshActivationDigest(current.forHistoricalRead(prepared, unboundInverse))
	if err != nil {
		return result, err
	}
	// This immutable boundary is separate from the file recovery intent. Its
	// presence prohibits signal replay even after an unacknowledged write.
	if err := write(sshRuntimeRecoveryReloadName, sshRuntimeRecoveryReload{1, recoveryDigest, restored, intent.Target}); err != nil {
		return result, err
	}
	// request owns the runtime checks through signal dispatch and observation.
	// Its consumed lease must not be checked again as if it were unattempted.
	// request serializes the target under its own mutex. Its policy callback
	// must not reenter identity/check and deadlock that mutex. Check identity
	// again only after request returns and releases its ownership lock.
	requestGuard := sshRollbackInventoryGuard(ctx, journal, intent.Transaction, current, parserCheck, baseFence)
	requestErr := lease.request(ctx, requestGuard)
	if lease.identity() != intent.Target {
		requestErr = errors.Join(requestErr, ErrInventoryChanged)
	}
	if err := errors.Join(requestErr, requestGuard()); err != nil {
		return result, err
	}
	result.RequestReturned = true
	// Only the concrete production target can carry this private observation.
	// A successful callback, caller boolean or authentication is insufficient.
	if target, ok := lease.(*sshActivationTarget); ok {
		observed, err := target.restoringReloadObservation(ctx, requestGuard)
		if err != nil {
			return result, err
		}
		if observed != nil {
			image, err := publishSSHRuntimeRecoveryObservation(ctx, journal, intent, recoveryDigest, restored, records, observed, requestGuard)
			if err != nil {
				return result, err
			}
			result.ReloadObservationDurable = true
			result.ReloadObservationSHA256 = digestBytes(image.data)
			result.ReloadObservationImageSHA256 = sshImageDigest(image)
		}
	}
	return result, nil
}
