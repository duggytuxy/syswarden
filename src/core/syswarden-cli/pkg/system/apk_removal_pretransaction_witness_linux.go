//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
)

// RetainSupervisorWitness connects this actual manager's held archival leaves
// to the original supervisor's independent durable witness. It records intent
// only. It neither commits a mutation phase, transfers a manager/writer lock,
// grants recovery, nor acknowledges the native hook.
//
// A refusal permanently consumes this attempt and retains all existing owners.
// The caller must close the complete traced family, reap the original roles and
// then call CloseAfterReaping. Partial or complete witness and archival bytes
// remain permanent debt; no error path deletes or promotes retained evidence.
func (o *apkRemovalPretransactionManager) RetainSupervisorWitness(ctx context.Context, returned *apkRemovalSupervisorReturn) (_ apkRemovalWitnessResponse, result error) {
	var empty apkRemovalWitnessResponse
	if o == nil {
		return empty, errors.New("APK supervisor witness requires the original manager owner")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	defer func() {
		if result != nil {
			o.failed = true
		}
	}()
	if err := claimAPKRemovalManagerWitnessIntent(returned); err != nil {
		return empty, err
	}
	if o.producerState == nil {
		return empty, errors.New("APK supervisor witness lost the original archival producer token")
	}
	o.producerState.mu.Lock()
	originalOwner := o.producerState.owner == o && o.producerState.used
	o.producerState.mu.Unlock()
	if !originalOwner || !o.attempted || !o.absenceAttempted || o.absence == nil || o.preparation == nil || o.store == nil || o.producer == nil || !o.producer.complete || o.producer.closed || o.producer.failed || o.producer.store != o.store || o.preparation.manager == nil || o.producer.manager != o.preparation.manager {
		return empty, errors.New("APK supervisor witness requires this exact complete live manager and archival producer")
	}
	if err := o.check(ctx); err != nil {
		return empty, err
	}
	record, _, _, err := o.preparation.decode()
	if err != nil {
		return empty, err
	}
	if err := checkAPKRemovalManagerWitnessReturn(ctx, o, returned, record); err != nil {
		return empty, err
	}
	source := &apkRemovalWitnessIntentRequest{Candidate: bytes.Clone(o.preparation.recordRaw)}
	source.ProducerIntent, err = readAPKRemovalWitnessOwnedLeaf(ctx, o.producer.metadata, "intent.json")
	if err != nil {
		return empty, err
	}
	source.ProducerPrepared, err = readAPKRemovalWitnessOwnedLeaf(ctx, o.producer.metadata, "prepared.json")
	if err != nil {
		return empty, err
	}
	if apkTransitionDigest(source.Candidate) != o.producer.binding.CandidateSHA256 || apkTransitionDigest(source.ProducerIntent) != o.producer.binding.IntentSHA256 || apkTransitionDigest(source.ProducerPrepared) != o.producer.binding.PreparedSHA256 {
		return empty, errors.New("APK supervisor witness source differs from its actual held archival binding")
	}
	if err := validateAPKRemovalWitnessIntentData(source, record.Plan, returned.outside, record.Keeper, record.Helper); err != nil {
		return empty, err
	}
	if err := o.check(ctx); err != nil {
		return empty, err
	}
	if err := checkAPKRemovalManagerWitnessReturn(ctx, o, returned, record); err != nil {
		return empty, err
	}
	response, err := returned.exchangeWitness(ctx, apkRemovalWitnessRequest{Schema: apkRemovalWitnessRequestSchema, Operation: "intent", Intent: source})
	if err != nil {
		return empty, err
	}
	// The original producer remains frozen and actionable authority remains
	// absent after independent witness publication. Full source checks also
	// reject an intervening caller or filesystem substitution before return.
	if err := o.check(ctx); err != nil {
		return empty, err
	}
	if err := checkAPKRemovalManagerWitnessReturn(ctx, o, returned, record); err != nil {
		return empty, err
	}
	if response.Operation != "intent" || response.Sequence != 1 || response.Committed {
		return empty, errors.New("APK supervisor witness returned authority outside original intent retention")
	}
	return response, nil
}

// The return owner carries this independent one-shot bit so copying a manager
// or retrying before a first send cannot create a second witness attempt. This
// does not consume the later, separately guarded commit-attempt token.
func claimAPKRemovalManagerWitnessIntent(returned *apkRemovalSupervisorReturn) error {
	if returned == nil || returned.shared == nil {
		return errors.New("APK manager witness has no original supervisor return")
	}
	returned.shared.mu.Lock()
	defer returned.shared.mu.Unlock()
	state := returned.shared
	if state.owner != returned || state.closed || state.failed || state.managerIntentAttempted || state.sequence != 0 || state.tail != "" || state.transaction != "" || state.commitAttempted || state.commit != nil {
		return errors.New("APK manager witness intent retention is one-shot")
	}
	state.managerIntentAttempted = true
	return nil
}

func checkAPKRemovalManagerWitnessReturn(ctx context.Context, owner *apkRemovalPretransactionManager, returned *apkRemovalSupervisorReturn, record apkRemovalKeeperJournalRecord) error {
	if owner == nil || owner.preparation == nil || owner.preparation.manager == nil || returned == nil || returned.shared == nil {
		return errors.New("APK manager witness binding is incomplete")
	}
	returned.shared.mu.Lock()
	defer returned.shared.mu.Unlock()
	if returned.shared.owner != returned || returned.shared.failed || returned.shared.closed || !returned.shared.managerIntentAttempted || returned.shared.familyClosed || returned.shared.closeRequested || !reflect.DeepEqual(returned.plan, record.Plan) || returned.keeper != record.Keeper || returned.supervisor != record.Plan.Supervisor || returned.native != record.Plan.Native || returned.helper != record.Helper {
		return errors.New("APK manager witness return belongs to another original transaction")
	}
	manager := owner.preparation.manager.Record()
	plan, err := apkRemovalBarrierPlanDigest(record.Plan)
	if err != nil {
		return err
	}
	if manager.Process != returned.outside || manager.BootID != record.Plan.Original.BootID || manager.PlanSHA256 != plan {
		return errors.New("APK manager witness outside process or original plan differs")
	}
	return returned.checkRoles(ctx, false)
}

func readAPKRemovalWitnessOwnedLeaf(ctx context.Context, journal *apkRemovalKeeperJournal, name string) ([]byte, error) {
	if journal == nil || (name != "intent.json" && name != "prepared.json") {
		return nil, errors.New("APK witness source leaf is outside the retained producer scope")
	}
	leaf, exists := journal.leaves[name]
	if !exists || leaf.file == nil || leaf.identity.Size <= 0 || leaf.identity.Size > apkRemovalManagerReceiptLimit {
		return nil, errors.New("APK witness source leaf lacks original descriptor custody")
	}
	if err := journal.checkLeaf(ctx, name); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.NewSectionReader(leaf.file, 0, leaf.identity.Size))
	if err != nil || int64(len(raw)) != leaf.identity.Size || apkTransitionDigest(raw) != leaf.sha256 {
		return nil, errors.Join(errors.New("APK witness held source bytes changed"), err)
	}
	if err := journal.checkLeaf(ctx, name); err != nil {
		return nil, err
	}
	return raw, nil
}
