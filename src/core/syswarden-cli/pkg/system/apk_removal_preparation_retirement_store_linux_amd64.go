//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"

	"syswarden-cli/pkg/preparationdebt"
)

const apkRetirementRequestSchema = "syswarden-apk-preparation-retirement-request/v1"
const apkFirstHookRetirementRequestSchema = "syswarden-apk-preparation-retirement-request/v3"
const apkFirstHookRetirementResponseSchema = "syswarden-apk-preparation-retirement-response/v3"
const apkRetirementResponseSchema = "syswarden-apk-preparation-retirement-response/v1"
const apkNoEffectRetirementRequestSchema = "syswarden-apk-preparation-no-effect-retirement-request/v1"
const apkNoEffectRetirementResponseSchema = "syswarden-apk-preparation-no-effect-retirement-response/v1"
const apkPrefixRetirementRequestSchema = "syswarden-apk-preparation-prefix-retirement-request/v1"
const apkPrefixRetirementResponseSchema = "syswarden-apk-preparation-prefix-retirement-response/v1"

func apkRetirementResponseSchemaFor(request apkRetirementRequest) string {
	if request.Schema == apkFirstHookRetirementRequestSchema {
		return apkFirstHookRetirementResponseSchema
	}
	if request.Schema == apkPrefixRetirementRequestSchema {
		return apkPrefixRetirementResponseSchema
	}
	if request.Schema == apkNoEffectRetirementRequestSchema {
		return apkNoEffectRetirementResponseSchema
	}
	return apkRetirementResponseSchema
}

type apkRetirementRequest struct {
	Schema          string `json:"schema"`
	Operation       string `json:"operation"`
	Challenge       string `json:"challenge"`
	Transaction     string `json:"transaction"`
	JournalSequence uint64 `json:"journal_sequence"`
	JournalTail     string `json:"journal_tail"`
	ScopeSHA256     string `json:"scope_sha256"`
}
type apkRetirementResponse struct {
	Schema            string `json:"schema"`
	Operation         string `json:"operation"`
	Challenge         string `json:"challenge"`
	RequestSHA256     string `json:"request_sha256"`
	Transaction       string `json:"transaction"`
	ScopeSHA256       string `json:"scope_sha256"`
	IntentSHA256      string `json:"intent_sha256"`
	CommitSHA256      string `json:"commit_sha256"`
	CatalogHeadSHA256 string `json:"catalog_head_sha256"`
	WriterConfirmed   bool   `json:"writer_confirmed"`
}

func validateAPKRetirementRequest(request apkRetirementRequest) error {
	profile := request.Schema == apkFirstHookRetirementRequestSchema && request.JournalSequence == 16 || request.Schema == apkRetirementRequestSchema && request.JournalSequence == 14 || request.Schema == apkNoEffectRetirementRequestSchema && request.JournalSequence == 2 || request.Schema == apkPrefixRetirementRequestSchema && (request.JournalSequence == 7 || request.JournalSequence == 11 || request.JournalSequence == 15)
	if !profile || request.Operation != "retire-terminal" || !validSHA256(request.Challenge) || !validAPKRemovalPreparationTransaction(request.Transaction) || !validSHA256(request.JournalTail) || !validSHA256(request.ScopeSHA256) {
		return errors.New("APK retirement request lacks its exact terminal generation fields")
	}
	return nil
}

type apkRetirementStore struct {
	owner                   *apkRetirementStore
	store                   *apkRemovalPreparationStore
	disk                    *apkRetirementDisk
	request                 apkRetirementRequest
	requestRaw, responseRaw []byte
	failed, confirmed       bool
}

func (w *apkRemovalPreparationStore) retireTerminal(ctx context.Context, b *apkRemovalGuardedSupervisorBootstrap, stop *apkRemovalFamilyLockStop, request apkRetirementRequest) (response []byte, result error) {
	if w == nil {
		return nil, errors.New("APK retirement requires the actual original supervisor store")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.owner != w || w.bootstrap != b || w.stop != stop || w.retirement != nil || w.failed || w.closed || !w.terminal {
		return nil, errors.New("APK retirement claim is one-shot and original-supervisor only")
	}
	r := &apkRetirementStore{store: w}
	r.owner = r
	w.retirement = r
	defer func() {
		if result != nil {
			r.failed = true
			w.failed = true
		}
	}()
	if err := w.checkPeer(ctx, false); err != nil {
		return nil, err
	}
	if err := w.check(ctx); err != nil {
		return nil, err
	}
	prefix := w.prefix != nil && w.prefix.owner == w.prefix && w.prefix.store == w && w.prefix.state.terminal && w.prefix.state.count >= 1 && w.prefix.state.count <= 3 && w.sequence == uint64(3+4*w.prefix.state.count) && w.noEffect == nil
	noEffect := w.prefix == nil && w.noEffect != nil && w.noEffect.owner == w.noEffect && w.noEffect.store == w && w.noEffect.confirmed && w.sequence == 2 && w.state == (apkRemovalPreparationJournalState{})
	fullRestoration := w.prefix == nil && w.noEffect == nil && w.sequence == apkRemovalPreparationTerminalSequence(w.scope) && (w.scope.Purpose != apkRemovalFirstHookPurpose || w.state.firstHookHeld != nil) && !w.state.managersAuthorized && w.state.managers == [2]string{} && w.state.managerRows == [2]apkRemovalManagerMutexRecord{} && w.state.images == [3]string{"restored", "restored", "restored"}
	if !apkRemovalImageOnlyPurpose(w.scope.Purpose) || !noEffect && !fullRestoration && !prefix || w.scope.Purpose == apkRemovalFirstHookPurpose && (noEffect || prefix) {
		return nil, errors.New("APK retirement requires the complete original absent-image terminal")
	}
	raw, err := apkExecutionJSON(request)
	if err != nil {
		return nil, err
	}
	expectedSchema := apkRetirementRequestSchema
	if w.scope.Purpose == apkRemovalFirstHookPurpose {
		expectedSchema = apkFirstHookRetirementRequestSchema
	}
	if prefix {
		expectedSchema = apkPrefixRetirementRequestSchema
	}
	if noEffect {
		expectedSchema = apkNoEffectRetirementRequestSchema
	}
	if validateAPKRetirementRequest(request) != nil || request.Schema != expectedSchema || request.Transaction != w.transaction || request.JournalSequence != w.sequence || request.JournalTail != w.tail || request.ScopeSHA256 != w.scopeDigest {
		return nil, errors.New("APK retirement packet differs from its actual original journal generation")
	}
	if w.challenges == nil || w.challenges[request.Challenge] {
		return nil, errors.New("APK retirement challenge was already consumed by this original journal")
	}
	w.challenges[request.Challenge] = true
	if err := decodeAPKTransitionJSON(raw, &r.request); err != nil {
		return nil, err
	}
	r.requestRaw = bytes.Clone(raw)
	if w.store == nil || len(w.store.directories) != 4 || len(w.store.paths) != 4 || w.store.paths[2] != "/var/backups" || w.store.paths[3] != preparationdebt.ActiveRoot || os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK retirement lacks the fixed original root ancestry")
	}
	sourceInfo, err := w.store.directories[3].file.Stat()
	if err != nil {
		return nil, err
	}
	transactionInfo, err := w.journal.directory.file.Stat()
	if err != nil {
		return nil, err
	}
	d := &apkRetirementDisk{parent: w.store.directories[2], source: w.store.directories[3], transactionDirectory: w.journal.directory, transaction: w.transaction, sourceIdentity: apkRetirementDirectoryIdentity(sourceInfo), transactionIdentity: apkRetirementDirectoryIdentity(transactionInfo), sourceFiles: map[string]apkRetirementFile{}, intent: preparationdebt.Intent{HeadSHA256: apkTransitionDigest(w.headRaw), TerminalReceiptSHA256: w.tail, ScopeSHA256: w.scopeDigest}}
	d.owner = d
	if w.scope.Purpose == apkRemovalFirstHookPurpose {
		d.intent.Schema = preparationdebt.EmptyRepositoriesIntentSchema
	}
	if prefix {
		d.intent.Schema = preparationdebt.PrefixIntentSchema
		d.intent.PrefixCount = w.prefix.state.count
	}
	if noEffect {
		d.intent.Schema = preparationdebt.NoEffectIntentSchema
	}
	r.disk = d
	d.sourceFiles["head.log"] = apkRetirementFile{file: w.head, identity: w.headIdentity, sha: apkTransitionDigest(w.headRaw)}
	for name, leaf := range w.journal.leaves {
		d.sourceFiles[w.transaction+"/"+name] = apkRetirementFile{file: leaf.file, identity: leaf.identity, sha: leaf.sha256}
	}
	if err := d.initialize(ctx); err != nil {
		return nil, err
	}
	if err := w.checkPeer(ctx, false); err != nil {
		return nil, err
	}
	if err := d.archive(ctx); err != nil {
		return nil, err
	}
	if err := w.checkPeer(ctx, false); err != nil {
		return nil, err
	}
	if err := d.commit(ctx); err != nil {
		return nil, err
	}
	observed, err := preparationdebt.InspectHeldCatalog(ctx, d.parent.root, d.catalog.root, d.catalog.file)
	if err != nil || observed.Entries != 1 || observed.LastCommitSHA256 != d.commitSHA || preparationdebt.Digest(observed.HeadRaw) != preparationdebt.Digest(d.headRaw) {
		return nil, errors.Join(errors.New("APK retirement final independent catalog inspection differs"), err)
	}
	if err := w.checkPeer(ctx, false); err != nil {
		return nil, err
	}
	if err := d.check(ctx); err != nil {
		return nil, err
	}
	r.confirmed = true
	value := apkRetirementResponse{Schema: apkRetirementResponseSchemaFor(request), Operation: request.Operation, Challenge: request.Challenge, RequestSHA256: apkTransitionDigest(r.requestRaw), Transaction: w.transaction, ScopeSHA256: w.scopeDigest, IntentSHA256: d.intentSHA, CommitSHA256: d.commitSHA, CatalogHeadSHA256: apkTransitionDigest(d.headRaw), WriterConfirmed: true}
	r.responseRaw, err = apkExecutionJSON(value)
	return bytes.Clone(r.responseRaw), err
}

func handleAPKRetirementRequest(ctx context.Context, b *apkRemovalGuardedSupervisorBootstrap, stop *apkRemovalFamilyLockStop, raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > apkRemovalPreparationPacketLimit {
		return nil, errors.New("APK retirement request exceeds its exact packet bound")
	}
	var request apkRetirementRequest
	if err := decodeAPKTransitionJSON(raw, &request); err != nil {
		return nil, err
	}
	canonical, err := apkExecutionJSON(request)
	if err != nil || !bytes.Equal(canonical, raw) || (request.Schema != apkFirstHookRetirementRequestSchema && request.Schema != apkRetirementRequestSchema && request.Schema != apkNoEffectRetirementRequestSchema && request.Schema != apkPrefixRetirementRequestSchema) {
		return nil, errors.Join(errors.New("APK retirement request is noncanonical"), err)
	}
	if b == nil || b.owner != b || b.preparationStore == nil {
		return nil, errors.New("APK retirement cannot adopt or construct a supervisor store")
	}
	return b.preparationStore.retireTerminal(ctx, b, stop, request)
}
