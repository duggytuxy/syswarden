//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
)

// This coordinator joins original-role custody to durable evidence before its
// caller may report the guarded bridge ready. It has no hook-ACK method: native
// semantics, complete descendant supervision and removal effects must still be
// admitted by the full dispatcher. It must be owned by one serialized caller.
type apkRemovalKeeperBridge struct {
	hostRecovery      *apkRemovalKeeperHostRecovery
	recovery          *apkRemovalKeeperRecovery
	journal           *apkRemovalKeeperJournal
	store             *apkRemovalStore
	host              string
	attempted, closed bool
}

func armAPKRemovalKeeperBridge(ctx context.Context, host, path string, plan apkRemovalBarrierPlan, snapshot *os.File, keeper, helper apkNativeProcess, handles []*os.File) (bridge *apkRemovalKeeperBridge, result error) {
	return armAPKRemovalKeeperBridgeWithPayload(ctx, host, path, plan, snapshot, keeper, helper, handles, nil, "")
}

func armAPKRemovalKeeperBridgeWithPayload(ctx context.Context, host, path string, plan apkRemovalBarrierPlan, snapshot *os.File, keeper, helper apkNativeProcess, handles []*os.File, payload *apkOriginalPayloadProposal, payloadSHA256 string) (bridge *apkRemovalKeeperBridge, result error) {
	return armAPKRemovalKeeperBridgeWithHost(ctx, host, path, plan, snapshot, keeper, helper, handles, payload, payloadSHA256, nil)
}

func armAPKRemovalKeeperBridgeWithHost(ctx context.Context, host, path string, plan apkRemovalBarrierPlan, snapshot *os.File, keeper, helper apkNativeProcess, handles []*os.File, payload *apkOriginalPayloadProposal, payloadSHA256 string, hostEvidence *apkRemovalHostEvidence) (bridge *apkRemovalKeeperBridge, result error) {
	return armAPKRemovalKeeperBridgeWithRelease(ctx, host, path, plan, snapshot, keeper, helper, handles, payload, payloadSHA256, hostEvidence, nil)
}

func armAPKRemovalKeeperBridgeWithRelease(ctx context.Context, host, path string, plan apkRemovalBarrierPlan, snapshot *os.File, keeper, helper apkNativeProcess, handles []*os.File, payload *apkOriginalPayloadProposal, payloadSHA256 string, hostEvidence *apkRemovalHostEvidence, original *authenticatedAPKCandidate) (bridge *apkRemovalKeeperBridge, result error) {
	return armAPKRemovalKeeperBridgeWithDormantServices(ctx, host, path, plan, snapshot, keeper, helper, handles, payload, payloadSHA256, hostEvidence, original, nil, nil)
}

func armAPKRemovalKeeperBridgeWithDormantServices(ctx context.Context, host, path string, plan apkRemovalBarrierPlan, snapshot *os.File, keeper, helper apkNativeProcess, handles []*os.File, payload *apkOriginalPayloadProposal, payloadSHA256 string, hostEvidence *apkRemovalHostEvidence, original *authenticatedAPKCandidate, dormant *apkRemovalDormantServices, guard func(context.Context) error) (bridge *apkRemovalKeeperBridge, result error) {
	c, err := captureAPKRemovalKeeperRecovery(ctx, host, plan, snapshot, keeper, helper, handles)
	if err != nil {
		return nil, err
	}
	b := &apkRemovalKeeperBridge{recovery: c, host: host}
	defer func() {
		if result != nil {
			result = errors.Join(result, b.Close())
			bridge = nil
		}
	}()
	record := apkRemovalKeeperJournalRecord{Schema: apkRemovalKeeperJournalSchema, Plan: c.plan, Keeper: keeper, Helper: helper, OriginalPayload: payload, OriginalPayloadSHA256: payloadSHA256}
	if payload != nil {
		record.Schema = apkRemovalKeeperPayloadJournalSchema
	}
	if hostEvidence != nil {
		raw, err := apkExecutionJSON(hostEvidence)
		if err != nil {
			return nil, err
		}
		record.Schema = apkRemovalKeeperHostJournalSchema
		record.OriginalHostSHA256 = apkTransitionDigest(raw)
	}
	if original != nil {
		record.Schema = apkRemovalKeeperReleaseJournalSchema
		record.OriginalRelease = apkRemovalReleaseBinding(original)
	}
	if dormant != nil {
		raw, err := apkExecutionJSON(dormant)
		if err != nil {
			return nil, err
		}
		record.Schema = apkRemovalKeeperDormantJournalSchema
		record.OriginalDormantServicesSHA256 = apkTransitionDigest(raw)
	}
	j, err := createAPKRemovalKeeperJournalWithDormantServices(ctx, host, path, record, c.snapshot, hostEvidence, original, dormant, guard)
	if err != nil {
		return nil, err
	}
	b.journal = j
	if j.payload != nil {
		if err = j.payload.RevalidateSource(ctx); err != nil {
			return nil, err
		}
	}
	if hostEvidence != nil {
		if err = j.revalidateHostSource(ctx, host); err != nil {
			return nil, err
		}
	}
	roles := []apkNativeProcess{keeper, c.plan.Supervisor, c.plan.Native, helper}
	for i, role := range roles {
		if err = validateAPKRemovalProcessHandle(ctx, c.handles[i], role); err != nil {
			return nil, err
		}
	}
	if _, err = observeAPKRemovalDescriptorFlock(ctx, host, c.plan.Native, &c.plan.Lock); err != nil {
		return nil, err
	}
	if err = j.Revalidate(ctx); err != nil {
		return nil, err
	}
	if dormant != nil {
		if err = j.revalidateDormantServicesSource(ctx, host, guard); err != nil {
			return nil, err
		}
	}
	return b, nil
}

func createAPKRemovalKeeperJournal(ctx context.Context, path string, record apkRemovalKeeperJournalRecord, snapshot *os.File) (journal *apkRemovalKeeperJournal, result error) {
	return createAPKRemovalKeeperJournalAt(ctx, "/", path, record, snapshot)
}

func createAPKRemovalKeeperJournalAt(ctx context.Context, host, path string, record apkRemovalKeeperJournalRecord, snapshot *os.File) (journal *apkRemovalKeeperJournal, result error) {
	return createAPKRemovalKeeperJournalWithHost(ctx, host, path, record, snapshot, nil)
}

func createAPKRemovalKeeperJournalWithHost(ctx context.Context, host, path string, record apkRemovalKeeperJournalRecord, snapshot *os.File, hostEvidence *apkRemovalHostEvidence) (journal *apkRemovalKeeperJournal, result error) {
	return createAPKRemovalKeeperJournalWithRelease(ctx, host, path, record, snapshot, hostEvidence, nil)
}

func createAPKRemovalKeeperJournalWithRelease(ctx context.Context, host, path string, record apkRemovalKeeperJournalRecord, snapshot *os.File, hostEvidence *apkRemovalHostEvidence, original *authenticatedAPKCandidate) (journal *apkRemovalKeeperJournal, result error) {
	return createAPKRemovalKeeperJournalWithDormantServices(ctx, host, path, record, snapshot, hostEvidence, original, nil, nil)
}

func createAPKRemovalKeeperJournalWithDormantServices(ctx context.Context, host, path string, record apkRemovalKeeperJournalRecord, snapshot *os.File, hostEvidence *apkRemovalHostEvidence, original *authenticatedAPKCandidate, dormant *apkRemovalDormantServices, guard func(context.Context) error) (journal *apkRemovalKeeperJournal, result error) {
	if (original != nil) != (record.OriginalRelease != nil) {
		return nil, errors.New("APK original release inputs differ from journal scope")
	}
	if original != nil {
		if err := verifyAPKRemovalOriginalRelease(ctx, record, original.manifest, original.signature, original.file, original.keys); err != nil {
			return nil, err
		}
	}
	if (hostEvidence != nil) != (record.OriginalHostSHA256 != "") {
		return nil, errors.New("APK keeper host custody scope differs")
	}
	if err := validateAPKRemovalKeeperJournalRecord(record); err != nil {
		return nil, err
	}
	if _, err := readAPKRemovalOriginalSnapshot(snapshot, record.Plan.SnapshotSHA256, record.Plan.Original); err != nil {
		return nil, err
	}
	if (dormant != nil) != (record.OriginalDormantServicesSHA256 != "") {
		return nil, errors.New("APK dormant service custody scope differs")
	}
	if dormant != nil {
		current, err := captureAPKRemovalDormantServices(ctx, host, record, hostEvidence, guard)
		if err != nil || !reflect.DeepEqual(current, dormant) {
			return nil, errors.Join(errors.New("APK dormant service source changed before original publication"), err)
		}
	}
	raw, err := apkExecutionJSON(record)
	if err != nil || len(raw) > 2<<20 {
		return nil, errors.Join(errors.New("APK keeper original record exceeds its bound"), err)
	}
	info, err := snapshot.Stat()
	if err != nil {
		return nil, err
	}
	j, err := openAPKRemovalKeeperJournalDirectory(ctx, path, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, j.Close())
			journal = nil
		}
	}()
	// Keep the decoded plan independent of the caller's mutable slices.
	if err = decodeAPKTransitionJSON(raw, &j.record); err != nil {
		return nil, err
	}
	j.digest = apkTransitionDigest(raw)
	if err = j.publish(ctx, "original.snapshot", io.NewSectionReader(snapshot, 0, info.Size()), info.Size()); err != nil {
		return nil, err
	}
	if err = j.capture("original.snapshot", record.Plan.SnapshotSHA256, apkRemovalSnapshotLimit); err != nil {
		return nil, err
	}
	if hostEvidence != nil {
		if err = j.publishHostEvidence(ctx, hostEvidence); err != nil {
			return nil, err
		}
	}
	if original != nil {
		if err = j.retainRelease(ctx, original); err != nil {
			return nil, err
		}
	}
	if dormant != nil {
		if err = j.publishDormantServices(ctx, dormant, hostEvidence); err != nil {
			return nil, err
		}
	}
	if err = j.publish(ctx, "original.json", bytes.NewReader(raw), int64(len(raw))); err != nil {
		return nil, err
	}
	if err = j.capture("original.json", j.digest, 2<<20); err != nil {
		return nil, err
	}
	if j.record.OriginalPayload != nil {
		if err = j.retainPayload(ctx, host); err != nil {
			return nil, err
		}
	}
	if err = j.Revalidate(ctx); err != nil {
		return nil, err
	}
	if dormant != nil {
		if err = j.revalidateDormantServicesSource(ctx, host, guard); err != nil {
			return nil, err
		}
	}
	return j, nil
}

// Persist the unchanged-state observation while the fresh database lease is
// still held. The caller owns a successful lease and must retain it through its
// remaining recovery checks. A failed or interrupted attempt is never replayed.
func (b *apkRemovalKeeperBridge) ObserveLoss(ctx context.Context) (lease *apkRemovalKeeperRecoveryLease, result error) {
	if b == nil || b.closed || b.attempted || b.recovery == nil || b.journal == nil {
		return nil, errors.New("APK keeper bridge is absent, closed or already attempted")
	}
	b.attempted = true
	if b.store != nil {
		if err := b.store.Revalidate(ctx); err != nil {
			return nil, err
		}
	}
	if err := b.journal.Revalidate(ctx); err != nil {
		return nil, err
	}
	held, err := b.recovery.Observe(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, held.Close())
			lease = nil
		}
	}()
	if b.journal.record.OriginalHostSHA256 != "" {
		if err = b.journal.revalidateHostSource(ctx, b.host); err != nil {
			return nil, err
		}
	}
	r := apkRemovalKeeperJournalObservation{"syswarden-apk-removal-keeper-observation/v1", b.journal.digest, true, held.Observation}
	if err = b.journal.validateObservation(r); err != nil {
		return nil, err
	}
	raw, err := apkExecutionJSON(r)
	if err != nil {
		return nil, err
	}
	if err = b.journal.publish(ctx, "keeper-loss-observed.json", bytes.NewReader(raw), int64(len(raw))); err != nil {
		return nil, err
	}
	if err = b.journal.capture("keeper-loss-observed.json", apkTransitionDigest(raw), 4096); err != nil {
		return nil, err
	}
	if err = held.Revalidate(ctx); err != nil {
		return nil, err
	}
	if err = b.journal.Revalidate(ctx); err != nil {
		return nil, err
	}
	if b.store != nil {
		if err := b.store.Revalidate(ctx); err != nil {
			return nil, err
		}
	}
	return held, nil
}

func (b *apkRemovalKeeperBridge) Close() error {
	if b == nil || b.closed {
		return nil
	}
	b.closed = true
	result := errors.Join(b.hostRecovery.Close(), b.recovery.Close(), b.journal.Close())
	if b.store != nil {
		result = errors.Join(result, b.store.Close())
	}
	return result
}
