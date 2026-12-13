//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sync"
)

const (
	apkRemovalPreparationRequestSchema  = "syswarden-apk-removal-preparation-request/v1"
	apkRemovalPreparationResponseSchema = "syswarden-apk-removal-preparation-response/v1"
	apkRemovalPreparationReceiptSchema  = "syswarden-apk-removal-preparation-receipt/v1"
	apkRemovalPreparationHeadSchema     = "syswarden-apk-removal-preparation-head/v1"
	apkRemovalPreparationPacketLimit    = 128 << 10
	apkRemovalPreparationMaximumRecords = 64
)

// Packets are bounded data on the original credentialed keeper channel. No
// decoded packet or retained receipt reconstructs a live preparation owner.
type apkRemovalPreparationJournalRequest struct {
	Schema          string                        `json:"schema"`
	Operation       string                        `json:"operation"`
	Challenge       string                        `json:"challenge"`
	Sequence        uint64                        `json:"sequence"`
	PreviousSHA256  string                        `json:"previous_sha256"`
	Index           int                           `json:"index"`
	Invocation      *apkRemovalPreparationRecord  `json:"invocation,omitempty"`
	Scope           *apkRemovalPreparationScope   `json:"scope,omitempty"`
	Image           *nativeActivationRuntimeFile  `json:"image,omitempty"`
	Manager         *apkRemovalManagerMutexRecord `json:"manager,omitempty"`
	FirstHookIntent *apkRemovalFirstHookIntent    `json:"first_hook_intent,omitempty"`
	FirstHookHeld   *apkRemovalFirstHookHeld      `json:"first_hook_held,omitempty"`
}

type apkRemovalPreparationJournalResponse struct {
	Schema         string `json:"schema"`
	Operation      string `json:"operation"`
	Challenge      string `json:"challenge"`
	Sequence       uint64 `json:"sequence"`
	PreviousSHA256 string `json:"previous_sha256"`
	ReceiptSHA256  string `json:"receipt_sha256"`
	HeadSHA256     string `json:"head_sha256"`
	Transaction    string `json:"transaction"`
}

type apkRemovalPreparationReceipt struct {
	Schema               string                              `json:"schema"`
	Transaction          string                              `json:"transaction"`
	Sequence             uint64                              `json:"sequence"`
	PreviousSHA256       string                              `json:"previous_sha256"`
	ScopeSHA256          string                              `json:"scope_sha256"`
	Original             apkRemovalStoppedOriginalOffer      `json:"original_snapshot"`
	OriginalRepositories *apkRemovalRepositoryBinding        `json:"original_repositories,omitempty"`
	Request              apkRemovalPreparationJournalRequest `json:"request"`
	TerminalRestoration  bool                                `json:"terminal_restoration"`
	NativeResume         bool                                `json:"native_resume"`
	PackageErase         bool                                `json:"package_erase"`
	HookAcknowledgment   bool                                `json:"hook_acknowledgment"`
}

type apkRemovalPreparationHead struct {
	Schema         string `json:"schema"`
	Transaction    string `json:"transaction"`
	Sequence       uint64 `json:"sequence"`
	PreviousSHA256 string `json:"previous_sha256"`
	ReceiptSHA256  string `json:"receipt_sha256"`
}

type apkRemovalPreparationStore struct {
	owner                    *apkRemovalPreparationStore
	mu                       sync.Mutex
	bootstrap                *apkRemovalGuardedSupervisorBootstrap
	stop                     *apkRemovalFamilyLockStop
	store                    *apkRemovalStore
	journal                  *apkRemovalKeeperJournal
	head                     *os.File
	headIdentity             apkTransitionIdentity
	headRaw                  []byte
	transaction              string
	sequence                 uint64
	tail                     string
	challenges               map[string]bool
	scope                    apkRemovalPreparationScope
	scopeDigest              string
	state                    apkRemovalPreparationJournalState
	failed, closed, terminal bool
	closeErr                 error
	retirement               *apkRetirementStore
	noEffect                 *apkNoEffectStore
	prefix                   *apkPrefixStore
}

// This state records completed durable publications only. Unknown physical
// effects after a failed publication remain debt, never an inferred old mode.
type apkRemovalPreparationJournalState struct {
	managersAuthorized bool
	managers           [2]string
	managerRows        [2]apkRemovalManagerMutexRecord
	images             [3]string
	imageRows          [3]nativeActivationRuntimeFile
	firstHookIntent    *apkRemovalFirstHookIntent
	firstHookHeld      *apkRemovalFirstHookHeld
}

func apkRemovalPreparationReceiptName(sequence uint64) string {
	return fmt.Sprintf("receipt-%06d.json", sequence)
}

func newAPKRemovalPreparationStore(ctx context.Context, b *apkRemovalGuardedSupervisorBootstrap, stop *apkRemovalFamilyLockStop) (*apkRemovalPreparationStore, error) {
	if ctx == nil || b == nil || stop == nil || os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK preparation journal requires its original root supervisor")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK preparation journal requires a finite supervisor deadline")
	}
	w := &apkRemovalPreparationStore{bootstrap: b, stop: stop, challenges: map[string]bool{}}
	w.owner = w
	if err := b.claimPreparationStore(ctx, w); err != nil {
		if b.owner == b && b.preparationStore == w {
			w.failed = true
			return w, err
		}
		return nil, err
	}
	// Every post-claim error returns the original partial owner for retention.
	if err := w.checkPeer(ctx, false); err != nil {
		w.failed = true
		return w, err
	}
	return w, nil
}

func (w *apkRemovalPreparationStore) checkPeer(ctx context.Context, _ bool) error {
	if w == nil || w.owner != w || w.closed || ctx == nil || w.bootstrap == nil || w.stop == nil {
		return errors.New("APK preparation journal lost its original supervisor owner")
	}
	b, s := w.bootstrap, w.stop
	if b.owner != b || b.preparationStore != w || b.preparation == nil || b.original == nil || b.original.bootstrap != b || !b.original.retained || b.original.stop != s || s.family == nil || s.supervisor != b.supervisor {
		return errors.New("APK preparation journal lacks its original snapshot and stopped family")
	}
	// The original offer checks this same bootstrap and native phase before
	// inspecting the offer. Recheck the phase below after reading the snapshot.
	if err := b.original.checkOffer(ctx); err != nil {
		return err
	}
	if err := attestAPKRemovalTransportedOriginal(b.original.snapshot, b.original.offer); err != nil {
		return err
	}
	if err := b.nativePreparationPhase(ctx, s); err != nil {
		return err
	}
	return ctx.Err()
}

func (w *apkRemovalPreparationStore) Handle(ctx context.Context, b *apkRemovalGuardedSupervisorBootstrap, stop *apkRemovalFamilyLockStop, request apkRemovalPreparationJournalRequest) (_ apkRemovalPreparationJournalResponse, result error) {
	var empty apkRemovalPreparationJournalResponse
	if w == nil {
		return empty, errors.New("APK preparation journal is absent")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() {
		if result != nil {
			w.failed = true
		}
	}()
	if b != w.bootstrap || stop != w.stop || w.failed || w.closed || w.terminal || w.prefix != nil {
		return empty, errors.New("APK preparation journal cannot adopt, replay or continue refused custody")
	}
	raw, err := apkExecutionJSON(request)
	if err != nil || len(raw) > apkRemovalPreparationPacketLimit {
		return empty, errors.Join(errors.New("APK preparation request exceeds its bound"), err)
	}
	var detached apkRemovalPreparationJournalRequest
	if err := decodeAPKTransitionJSON(raw, &detached); err != nil {
		return empty, err
	}
	request = detached
	if err := w.checkPeer(ctx, false); err != nil {
		return empty, err
	}
	if err := w.check(ctx); err != nil {
		return empty, err
	}
	schemaScope := w.scope
	if w.sequence == 0 && request.Scope != nil {
		schemaScope = *request.Scope
	}
	requestSchema, responseSchema, receiptSchema, _ := apkRemovalPreparationSchemas(schemaScope)
	if request.Schema != requestSchema || request.Sequence != w.sequence+1 || request.Sequence > apkRemovalPreparationMaximumRecords || request.PreviousSHA256 != w.tail || !validSHA256(request.Challenge) || w.challenges[request.Challenge] {
		return empty, errors.New("APK preparation request repeats or detaches its original tail")
	}
	next := w.state
	if request.Operation == "intent" {
		if w.sequence != 0 || request.Index != -1 || request.Invocation == nil || request.Scope == nil || request.Image != nil || request.Manager != nil || request.FirstHookIntent != nil || request.FirstHookHeld != nil {
			return empty, errors.New("APK preparation full intent must precede every effect")
		}
		if err := w.validateIntent(ctx, *request.Invocation, *request.Scope); err != nil {
			return empty, err
		}
	} else {
		if w.sequence == 0 || request.Invocation != nil || request.Scope != nil {
			return empty, errors.New("APK preparation progress lacks its original full intent")
		}
		if err := w.validateFirstHookProgress(ctx, request); err != nil {
			return empty, err
		}
		if err := next.advance(w.scope, request); err != nil {
			return empty, err
		}
	}
	w.challenges[request.Challenge] = true
	if request.Operation == "intent" {
		w.scope = *request.Scope
		_, w.scopeDigest, err = w.scope.canonical()
		if err != nil {
			return empty, err
		}
		if err := w.begin(ctx); err != nil {
			return empty, err
		}
	}
	receipt := apkRemovalPreparationReceipt{Schema: receiptSchema, NativeResume: w.scope.Purpose == apkRemovalFirstHookPurpose && request.Sequence >= 9, Transaction: w.transaction, Sequence: request.Sequence, PreviousSHA256: w.tail, ScopeSHA256: w.scopeDigest, Original: b.original.offer, Request: request, TerminalRestoration: request.Operation == "terminal"}
	if w.scope.Purpose == apkRemovalFirstHookPurpose {
		receipt.OriginalRepositories = &stop.repositories
	}
	raw, err = apkExecutionJSON(receipt)
	if err != nil || len(raw) > apkRemovalPreparationPacketLimit {
		return empty, errors.Join(errors.New("APK preparation receipt exceeds its bound"), err)
	}
	if err := w.publishReceipt(ctx, receipt, raw, false); err != nil {
		return empty, err
	}
	w.sequence, w.tail, w.state = request.Sequence, apkTransitionDigest(raw), next
	w.terminal = request.Operation == "terminal"
	if err := w.check(ctx); err != nil {
		return empty, err
	}
	if err := w.checkPeer(ctx, false); err != nil {
		return empty, err
	}
	return apkRemovalPreparationJournalResponse{Schema: responseSchema, Operation: request.Operation, Challenge: request.Challenge, Sequence: w.sequence, PreviousSHA256: request.PreviousSHA256, ReceiptSHA256: w.tail, HeadSHA256: apkTransitionDigest(w.headRaw), Transaction: w.transaction}, nil
}

func (w *apkRemovalPreparationStore) validateIntent(ctx context.Context, p apkRemovalPreparationRecord, s apkRemovalPreparationScope) error {
	b := w.bootstrap
	if err := validateAPKRemovalPreparationRecord(p); err != nil {
		return err
	}
	_, digest, err := s.canonical()
	if err != nil || !reflect.DeepEqual(p, *b.preparation) || p.Operation != "apply" || p.Approval != digest || p.Selected != b.packet.Selected || p.BootID != b.packet.BootID || p.CLISHA256 != b.packet.Source.SHA256 || s.Selected != p.Selected || s.BootID != p.BootID || s.SourceVersion != p.Version || s.ManifestSHA256 != p.ManifestSHA256 || s.SignatureSHA256 != p.SignatureSHA256 || s.ArchiveSHA256 != p.ArchiveSHA256 || !reflect.DeepEqual(s.Runtime, b.packet.Inputs) {
		return errors.Join(errors.New("APK preparation intent differs from its actual original invocation"), err)
	}
	original, err := readAPKRemovalOriginalSnapshot(b.original.snapshot, b.original.offer.SnapshotSHA256, b.original.offer.Binding)
	if err != nil {
		return err
	}
	if s.World.SHA256 != apkTransitionDigest(original.World) || s.Database.SHA256 != apkTransitionDigest(original.Database) || s.World.Identity.Size != int64(len(original.World)) || s.Database.Identity.Size != int64(len(original.Database)) {
		return errors.New("APK preparation scope differs from the actual transported original native bytes")
	}
	return w.checkPeer(ctx, false)
}

func (w *apkRemovalPreparationStore) begin(ctx context.Context) error {
	if w.store != nil || w.journal != nil || w.head != nil {
		return errors.New("APK preparation namespace creation is one-shot")
	}
	var err error
	w.store, err = createAPKRemovalPreparationStorage(ctx, "/")
	if err != nil {
		return err
	}
	if err := w.store.claimEmpty(ctx); err != nil {
		return err
	}
	nonce, err := apkRemovalDispatchChallenge()
	if err != nil {
		return err
	}
	w.transaction = "attempt-" + nonce
	w.journal, err = newAPKRemovalProducerJournal(ctx, w.store.paths[3], w.store.directories[3], w.transaction)
	if err != nil {
		return err
	}
	return w.createHead(ctx)
}

func handleAPKRemovalPreparationRequest(ctx context.Context, b *apkRemovalGuardedSupervisorBootstrap, stop *apkRemovalFamilyLockStop, raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > apkRemovalPreparationPacketLimit {
		return nil, errors.New("APK preparation packet exceeds its fixed bound")
	}
	var prefix apkPrefixRequest
	if decodeAPKTransitionJSON(raw, &prefix) == nil && prefix.Schema == apkPrefixRequestSchema {
		return handleAPKPrefixRequest(ctx, b, stop, raw)
	}
	var noEffect apkNoEffectRequest
	if decodeAPKTransitionJSON(raw, &noEffect) == nil && noEffect.Schema == apkNoEffectRequestSchema {
		return handleAPKNoEffectRequest(ctx, b, stop, raw)
	}
	var retirement apkRetirementRequest
	if decodeAPKTransitionJSON(raw, &retirement) == nil && (retirement.Schema == apkFirstHookRetirementRequestSchema || retirement.Schema == apkRetirementRequestSchema || retirement.Schema == apkNoEffectRetirementRequestSchema || retirement.Schema == apkPrefixRetirementRequestSchema) {
		return handleAPKRetirementRequest(ctx, b, stop, raw)
	}
	var request apkRemovalPreparationJournalRequest
	if err := decodeAPKTransitionJSON(raw, &request); err != nil {
		return nil, err
	}
	canonical, err := apkExecutionJSON(request)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, errors.Join(errors.New("APK preparation packet is noncanonical"), err)
	}
	if b == nil || b.owner != b {
		return nil, errors.New("APK preparation packet lacks original bootstrap")
	}
	if b.preparationStore == nil {
		if request.Operation != "intent" {
			return nil, errors.New("APK preparation journal requires full original intent first")
		}
		if _, err := newAPKRemovalPreparationStore(ctx, b, stop); err != nil {
			return nil, err
		}
	}
	response, err := b.preparationStore.Handle(ctx, b, stop, request)
	if err != nil {
		return nil, err
	}
	return apkExecutionJSON(response)
}

func (w *apkRemovalPreparationStore) CloseAfterReaping(ctx context.Context) error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.owner != w || w.bootstrap == nil || w.bootstrap.preparationStore != w || w.stop == nil || w.stop.family == nil {
		return errors.New("copied APK preparation store cannot close original custody")
	}
	if w.closed {
		return w.closeErr
	}
	if ctx == nil || ctx.Err() != nil {
		return errors.New("APK preparation closure requires live bounded context")
	}
	select {
	case <-w.stop.family.done:
	default:
		return errors.New("APK preparation store closure precedes actual family reaping")
	}
	final := w.stop.family.final
	if !final.Record.CleanupComplete || !final.Record.OriginalGroupsReaped || !final.Record.WaitChildrenExhausted {
		return errors.New("APK preparation store retains incomplete actual family cleanup")
	}
	reaped, err := apkRemovalOriginalProcessReaped(ctx, w.stop.handle)
	if err != nil || !reaped {
		return errors.Join(errors.New("APK preparation store retains original native handle"), err)
	}
	w.closed = true
	var result error
	if w.retirement != nil && w.retirement.disk != nil {
		result = errors.Join(result, w.retirement.disk.close())
	}
	if w.head != nil {
		result = errors.Join(result, w.head.Close())
	}
	if w.journal != nil {
		result = errors.Join(result, w.journal.Close())
	}
	if w.store != nil {
		result = errors.Join(result, w.store.Close())
	}
	w.closeErr = result
	return result
}
