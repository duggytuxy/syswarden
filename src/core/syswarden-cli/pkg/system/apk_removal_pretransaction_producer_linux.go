//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
)

const apkRemovalArchivalProducerSchema = "syswarden-apk-removal-archival-producer/v1"
const apkRemovalArchivalOnlyLeaf = "archival-only.json"

type apkRemovalArchivalProducerIntent struct {
	Schema                       string                          `json:"schema"`
	CandidateSHA256              string                          `json:"candidate_sha256"`
	ManagerDirectory             string                          `json:"manager_directory"`
	ManagerReceipts              apkRemovalManagerReceiptBinding `json:"manager_receipts"`
	OriginalDirectory            string                          `json:"original_directory"`
	Store                        apkTransitionIdentity           `json:"store"`
	StoreMountID                 uint64                          `json:"store_mount_id"`
	Observer                     apkNativeProcess                `json:"observer"`
	BootID                       string                          `json:"boot_id"`
	ConsumerExclusion            bool                            `json:"consumer_exclusion"`
	RecoveryAuthorized           bool                            `json:"recovery_authorized"`
	HookAcknowledgmentAuthorized bool                            `json:"hook_acknowledgment_authorized"`
}

type apkRemovalArchivalProducerPrepared struct {
	Schema                       string                         `json:"schema"`
	IntentSHA256                 string                         `json:"intent_sha256"`
	CandidateSHA256              string                         `json:"candidate_sha256"`
	OriginalLeaves               []apkRemovalManagerReceiptLeaf `json:"original_leaves"`
	OriginalPayloadSHA256        string                         `json:"original_payload_sha256"`
	CleanupRequired              bool                           `json:"cleanup_required"`
	ConsumerExclusion            bool                           `json:"consumer_exclusion"`
	RecoveryAuthorized           bool                           `json:"recovery_authorized"`
	HookAcknowledgmentAuthorized bool                           `json:"hook_acknowledgment_authorized"`
}

// This is a copyable evidence binding, never live ownership or authority to
// acknowledge, restore or erase. An external durable tail owner is still absent.
type apkRemovalArchivalProducerBinding struct {
	Schema                       string `json:"schema"`
	Directory                    string `json:"directory"`
	CandidateSHA256              string `json:"candidate_sha256"`
	IntentSHA256                 string `json:"intent_sha256"`
	PreparedSHA256               string `json:"prepared_sha256,omitempty"`
	CleanupRequired              bool   `json:"cleanup_required"`
	ConsumerExclusion            bool   `json:"consumer_exclusion"`
	RecoveryAuthorized           bool   `json:"recovery_authorized"`
	HookAcknowledgmentAuthorized bool   `json:"hook_acknowledgment_authorized"`
}

// Copies retain one shared attempt token, bound to the originating owner.
type apkRemovalArchivalProducerState struct {
	mu    sync.Mutex
	owner *apkRemovalPretransactionManager
	used  bool
}

func claimAPKRemovalArchivalProducer(o *apkRemovalPretransactionManager) error {
	if o == nil || o.producerState == nil {
		return errors.New("APK archival producer lacks its original manager attempt token")
	}
	state := o.producerState
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.used {
		return errors.New("APK archival producer attempt is one-shot")
	}
	state.used = true
	if state.owner != o {
		return errors.New("APK archival producer requires the originating manager owner")
	}
	return nil
}

type apkRemovalArchivalProducer struct {
	store                                    *apkRemovalStore // Borrowed from the same live manager; never reopened.
	manager                                  *apkRemovalManagerCustody
	metadata, original                       *apkRemovalKeeperJournal
	payloadBin                               *pinnedServiceDirectory
	intent                                   apkRemovalArchivalProducerIntent
	binding                                  apkRemovalArchivalProducerBinding
	archiveCreated, complete, closed, failed bool
}

func (p *apkRemovalArchivalProducer) Close() error {
	if p == nil || p.closed {
		return nil
	}
	p.closed = true
	// Closing descriptors does not delete any partial or complete archival debt.
	var result error
	if p.payloadBin != nil {
		result = errors.Join(result, p.payloadBin.file.Close(), p.payloadBin.root.Close())
	}
	return errors.Join(result, p.original.Close(), p.metadata.Close())
}

func (p *apkRemovalArchivalProducer) check(ctx context.Context, original bool) error {
	if p == nil || p.closed || p.failed || ctx == nil || p.store == nil || p.metadata == nil || p.manager == nil {
		return errors.New("APK archival producer is unavailable or refused")
	}
	if err := checkAPKRemovalProducerStoreLock(ctx, p.store); err != nil {
		return err
	}
	if err := apkRemovalProducerDirectoryNames(p.store.directories[3], map[string]bool{p.intent.ManagerDirectory: true, p.binding.Directory: true}); err != nil {
		return err
	}
	storeInfo, err := p.store.directories[3].file.Stat()
	storeMount, mountErr := openRCWireGuardMutexMount(p.store.directories[3].file)
	if err != nil || mountErr != nil || apkRemovalHostIdentity(storeInfo) != p.intent.Store || storeMount != p.intent.StoreMountID {
		return errors.Join(errors.New("APK archival producer original store changed"), err, mountErr)
	}
	if err := p.metadata.checkDirectories(ctx); err != nil {
		return err
	}
	names := map[string]bool{}
	for name := range p.metadata.leaves {
		names[name] = true
	}
	if p.archiveCreated {
		names["original"] = true
	}
	if err := apkRemovalProducerDirectoryNames(p.metadata.directory, names); err != nil {
		return err
	}
	for name := range p.metadata.leaves {
		if err := p.metadata.checkLeaf(ctx, name); err != nil {
			return err
		}
	}
	if p.payloadBin != nil {
		if err := attestRetainedDirectoryParent(filepath.Join(p.original.path, apkRemovalKeeperPayloadDirectory, "original-runtime/bin"), p.payloadBin, false); err != nil {
			return err
		}
	}
	if original && p.original != nil {
		if err := p.original.Revalidate(ctx); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(p.manager.ReceiptBinding(), p.intent.ManagerReceipts) {
		return errors.New("APK archival producer acquired receipt prefix changed")
	}
	// This checks the actual mutex descriptors and their exact original-input
	// projection, including unrelated manager files and directory membership.
	if err := p.manager.Revalidate(ctx); err != nil {
		return err
	}
	return checkAPKRemovalProducerStoreLock(ctx, p.store)
}

func validateAPKRemovalProducerPrefix(candidate []byte, manager *apkRemovalManagerCustody) (apkRemovalManagerReceiptBinding, error) {
	empty := apkRemovalManagerReceiptBinding{}
	if manager == nil || manager.receipts == nil || manager.receipts.journal == nil || !manager.receipts.writer || manager.receipts.failed || manager.receipts.released {
		return empty, errors.New("APK archival producer requires the actual acquired manager receipt writer")
	}
	binding := manager.ReceiptBinding()
	names := []string{"candidate.json", "intent.json", "syswarden-core.created.json", "syswarden-core.acquired.json", "syswarden-firewall.created.json", "syswarden-firewall.acquired.json"}
	if binding.Schema != apkRemovalManagerReceiptSchema || len(binding.Leaves) != len(names) || len(manager.receipts.created) != 2 || len(manager.receipts.acquired) != 2 {
		return empty, errors.New("APK archival producer requires the complete six-leaf acquisition prefix")
	}
	for i, name := range names {
		if binding.Leaves[i].Name != name || !validSHA256(binding.Leaves[i].SHA256) {
			return empty, errors.New("APK archival producer receipt order differs")
		}
	}
	if binding.Leaves[0].SHA256 != apkTransitionDigest(candidate) || manager.receipts.intent.CandidateSHA256 != binding.Leaves[0].SHA256 {
		return empty, errors.New("APK archival producer candidate differs from the retained receipt")
	}
	leaf := manager.receipts.journal.leaves["candidate.json"]
	if leaf.file == nil {
		return empty, errors.New("APK archival producer original candidate descriptor is absent")
	}
	raw, err := io.ReadAll(io.NewSectionReader(leaf.file, 0, leaf.identity.Size))
	if err != nil || !bytes.Equal(raw, candidate) {
		return empty, errors.Join(errors.New("APK archival producer original candidate bytes differ"), err)
	}
	return binding, nil
}

// This lower boundary remains private and requires real store and manager
// owners. The public-facing manager method separately checks original roles,
// startup, source, absence and native descriptor custody before calling it.
func beginAPKRemovalArchivalProducer(ctx context.Context, store *apkRemovalStore, receiptPath string, candidate []byte, manager *apkRemovalManagerCustody) (_ *apkRemovalArchivalProducer, result error) {
	if err := checkAPKRemovalProducerStoreLock(ctx, store); err != nil {
		return nil, err
	}
	if err := manager.Revalidate(ctx); err != nil {
		return nil, err
	}
	prefix, err := validateAPKRemovalProducerPrefix(candidate, manager)
	if err != nil {
		return nil, err
	}
	var record apkRemovalKeeperJournalRecord
	if err := decodeAPKTransitionJSON(candidate, &record); err != nil {
		return nil, err
	}
	if record.Schema != apkRemovalKeeperDormantJournalSchema {
		return nil, errors.New("APK archival producer requires exact original dormant evidence")
	}
	if err := validateAPKRemovalKeeperJournalRecord(record); err != nil {
		return nil, err
	}
	digest := apkTransitionDigest(candidate)
	managerName := "manager-" + digest
	if receiptPath != filepath.Join(store.paths[3], managerName) || manager.receipts.journal.path != receiptPath || manager.host != store.paths[0] {
		return nil, errors.New("APK archival producer does not own this exact manager attempt")
	}
	if err := apkRemovalProducerDirectoryNames(store.directories[3], map[string]bool{managerName: true}); err != nil {
		return nil, err
	}
	info, err := store.directories[3].file.Stat()
	if err != nil {
		return nil, err
	}
	mount, err := openRCWireGuardMutexMount(store.directories[3].file)
	if err != nil {
		return nil, err
	}
	view := manager.Record()
	p := &apkRemovalArchivalProducer{store: store, manager: manager, intent: apkRemovalArchivalProducerIntent{Schema: apkRemovalArchivalProducerSchema, CandidateSHA256: digest, ManagerDirectory: managerName, ManagerReceipts: prefix, OriginalDirectory: "original", Store: apkRemovalHostIdentity(info), StoreMountID: mount, Observer: view.Process, BootID: view.BootID}, binding: apkRemovalArchivalProducerBinding{Schema: apkRemovalArchivalProducerSchema, Directory: apkRemovalArchivalProducerPrefix + digest, CandidateSHA256: digest, CleanupRequired: true}}
	// A non-nil failed producer is returned after the first possible namespace
	// effect. Its caller retains it alongside the actual manager until reaping.
	defer func() {
		if result != nil {
			p.failed = true
		}
	}()
	p.metadata, err = newAPKRemovalProducerJournal(ctx, store.paths[3], store.directories[3], p.binding.Directory)
	if err != nil {
		return p, err
	}
	raw, err := apkExecutionJSON(p.intent)
	if err != nil {
		return p, err
	}
	if err := p.publish(ctx, "intent.json", raw); err != nil {
		return p, err
	}
	p.binding.IntentSHA256 = apkTransitionDigest(raw)
	return p, p.check(ctx, false)
}

func (p *apkRemovalArchivalProducer) retainOriginal(ctx context.Context, source *apkRemovalDormantPreparation) error {
	if p == nil || p.original != nil || p.archiveCreated {
		return errors.New("APK archival original retention is one-shot")
	}
	if source == nil || source.manager != p.manager || source.archive == nil || source.roles == nil || source.roles.snapshot == nil || source.recordSHA256 != p.binding.CandidateSHA256 {
		return errors.New("APK archival producer lost its concrete original preparation")
	}
	if err := p.check(ctx, false); err != nil {
		return err
	}
	record, host, dormant, err := source.decode()
	if err != nil {
		return err
	}
	if _, err := readAPKRemovalOriginalSnapshot(source.roles.snapshot, record.Plan.SnapshotSHA256, record.Plan.Original); err != nil {
		return err
	}
	p.original, err = newAPKRemovalProducerJournal(ctx, p.metadata.path, p.metadata.directory, "original")
	if err != nil {
		return err
	}
	p.archiveCreated = true
	j := p.original
	j.record, j.digest = record, source.recordSHA256
	// Publish this marker before any ordinary journal leaf. Existing reopen
	// rejects both the reserved parent namespace and this unrecognized leaf.
	marker, err := apkExecutionJSON(p.binding)
	if err != nil {
		return err
	}
	if err := j.publish(ctx, apkRemovalArchivalOnlyLeaf, bytes.NewReader(marker), int64(len(marker))); err != nil {
		return err
	}
	if err := j.capture(apkRemovalArchivalOnlyLeaf, apkTransitionDigest(marker), apkRemovalManagerReceiptLimit); err != nil {
		return err
	}
	snapshot, err := source.roles.snapshot.Stat()
	if err != nil {
		return err
	}
	if err := j.publish(ctx, "original.snapshot", io.NewSectionReader(source.roles.snapshot, 0, snapshot.Size()), snapshot.Size()); err != nil {
		return err
	}
	if err := j.capture("original.snapshot", record.Plan.SnapshotSHA256, apkRemovalSnapshotLimit); err != nil {
		return err
	}
	if err := j.publishHostEvidence(ctx, host); err != nil {
		return err
	}
	original := &authenticatedAPKCandidate{file: source.archive, manifest: source.manifest, signature: source.signature, keys: source.keys}
	if err := j.retainRelease(ctx, original); err != nil {
		return err
	}
	if err := j.publishDormantServices(ctx, dormant, host); err != nil {
		return err
	}
	// Publish exact retained original bytes, not a newly captured manager view.
	if err := j.publish(ctx, "original.json", bytes.NewReader(source.recordRaw), int64(len(source.recordRaw))); err != nil {
		return err
	}
	if err := j.capture("original.json", source.recordSHA256, 2<<20); err != nil {
		return err
	}
	j.payload, p.payloadBin, err = retainAPKRemovalProducerPayload(ctx, source.host, j)
	if err != nil {
		return err
	}
	return p.check(ctx, true)
}

func (p *apkRemovalArchivalProducer) recordPrepared(ctx context.Context) error {
	if p == nil || p.original == nil || p.complete || p.binding.IntentSHA256 == "" {
		return errors.New("APK archival preparation is incomplete or already recorded")
	}
	if err := p.check(ctx, true); err != nil {
		return err
	}
	value := apkRemovalArchivalProducerPrepared{Schema: apkRemovalArchivalProducerSchema, IntentSHA256: p.binding.IntentSHA256, CandidateSHA256: p.binding.CandidateSHA256, OriginalPayloadSHA256: p.original.record.OriginalPayloadSHA256, CleanupRequired: true}
	for name, leaf := range p.original.leaves {
		value.OriginalLeaves = append(value.OriginalLeaves, apkRemovalManagerReceiptLeaf{Name: name, SHA256: leaf.sha256})
	}
	sort.Slice(value.OriginalLeaves, func(i, j int) bool { return value.OriginalLeaves[i].Name < value.OriginalLeaves[j].Name })
	raw, err := apkExecutionJSON(value)
	if err != nil {
		return err
	}
	if err := p.publish(ctx, "prepared.json", raw); err != nil {
		return err
	}
	p.binding.PreparedSHA256, p.complete = apkTransitionDigest(raw), true
	return p.check(ctx, true)
}

// RetainOriginalArchive is deliberately not a journal promotion or ACK method.
// It consumes this live owner's one-shot attempt, never caller-supplied copies.
// Every error preserves manager/absence custody until CloseAfterReaping.
func (o *apkRemovalPretransactionManager) RetainOriginalArchive(ctx context.Context) (_ apkRemovalArchivalProducerBinding, result error) {
	empty := apkRemovalArchivalProducerBinding{}
	if o == nil {
		return empty, errors.New("APK archival producer requires the actual manager owner")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	defer func() {
		if result != nil {
			o.failed = true
			if o.producer != nil {
				o.producer.failed = true
			}
		}
	}()
	if err := claimAPKRemovalArchivalProducer(o); err != nil {
		return empty, err
	}
	if !o.attempted || !o.absenceAttempted || o.absence == nil || o.store == nil || o.preparation == nil || o.preparation.manager == nil {
		return empty, errors.New("APK archival producer requires acquired manager and real configuration-absence custody")
	}
	if err := o.check(ctx); err != nil {
		return empty, err
	}
	p := o.preparation
	var err error
	o.producer, err = beginAPKRemovalArchivalProducer(ctx, o.store, o.receiptPath, p.recordRaw, p.manager)
	if err != nil {
		return empty, err
	}
	if err := o.producer.retainOriginal(ctx, p); err != nil {
		return empty, err
	}
	// Recheck all original sources and roles after the retained original copy,
	// then retain the separate archival status. No callable authority escapes.
	if err := o.check(ctx); err != nil {
		return empty, err
	}
	if err := o.producer.recordPrepared(ctx); err != nil {
		return empty, err
	}
	if err := o.check(ctx); err != nil {
		return empty, err
	}
	return o.producer.binding, nil
}

func (o *apkRemovalPretransactionManager) ArchivalEvidence() apkRemovalArchivalProducerBinding {
	if o == nil {
		return apkRemovalArchivalProducerBinding{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.producer == nil {
		return apkRemovalArchivalProducerBinding{}
	}
	return o.producer.binding
}
