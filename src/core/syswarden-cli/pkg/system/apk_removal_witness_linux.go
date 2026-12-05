//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"sync"
)

const (
	apkRemovalWitnessRequestSchema  = "syswarden-apk-removal-witness-request/v1"
	apkRemovalWitnessResponseSchema = "syswarden-apk-removal-witness-response/v1"
	apkRemovalWitnessReceiptSchema  = "syswarden-apk-removal-witness-receipt/v1"
	apkRemovalWitnessHeadSchema     = "syswarden-apk-removal-witness-head/v1"
	apkRemovalWitnessPacketLimit    = 128 << 10
	apkRemovalWitnessPhaseLimit     = 32 << 10
	apkRemovalWitnessMaximumRecords = 64
)

// These packets are data for the original authenticated supervisor session.
// Decoding them never creates that session, a consumer owner or hook authority.
// The envelope kind is distinct from initial readiness and keeper handoff.
type apkRemovalWitnessRequest struct {
	Schema         string                          `json:"schema"`
	Operation      string                          `json:"operation"`
	Challenge      string                          `json:"challenge"`
	Sequence       uint64                          `json:"sequence"`
	PreviousSHA256 string                          `json:"previous_sha256"`
	Intent         *apkRemovalWitnessIntentRequest `json:"intent,omitempty"`
	Phase          []byte                          `json:"phase,omitempty"`
}

type apkRemovalWitnessIntentRequest struct {
	Candidate        []byte `json:"candidate"`
	ProducerIntent   []byte `json:"producer_intent"`
	ProducerPrepared []byte `json:"producer_prepared"`
}

type apkRemovalWitnessResponse struct {
	Schema         string `json:"schema"`
	Operation      string `json:"operation"`
	Challenge      string `json:"challenge"`
	Sequence       uint64 `json:"sequence"`
	PreviousSHA256 string `json:"previous_sha256"`
	ReceiptSHA256  string `json:"receipt_sha256"`
	HeadSHA256     string `json:"head_sha256"`
	Transaction    string `json:"transaction"`
	Committed      bool   `json:"committed"`
}

// A durable witness attests only the exact bytes received from the live bound
// outside owner. Commit means those preparation bytes reached both durable
// publications. It does not authorize mutation, release a lock or ACK a hook.
type apkRemovalWitnessReceipt struct {
	Schema                       string                          `json:"schema"`
	Transaction                  string                          `json:"transaction"`
	Operation                    string                          `json:"operation"`
	Challenge                    string                          `json:"challenge"`
	Sequence                     uint64                          `json:"sequence"`
	PreviousSHA256               string                          `json:"previous_sha256"`
	PlanSHA256                   string                          `json:"plan_sha256"`
	CandidateSHA256              string                          `json:"candidate_sha256"`
	BootID                       string                          `json:"boot_id"`
	Outside                      apkNativeProcess                `json:"outside"`
	Supervisor                   apkNativeProcess                `json:"supervisor"`
	Keeper                       apkNativeProcess                `json:"keeper"`
	Native                       apkNativeProcess                `json:"native"`
	Helper                       apkNativeProcess                `json:"helper"`
	Intent                       *apkRemovalWitnessIntentRequest `json:"intent,omitempty"`
	Phase                        []byte                          `json:"phase,omitempty"`
	RecoveryRequired             bool                            `json:"recovery_required"`
	MutationAuthorized           bool                            `json:"mutation_authorized"`
	RecoveryAuthorized           bool                            `json:"recovery_authorized"`
	HookAcknowledgmentAuthorized bool                            `json:"hook_acknowledgment_authorized"`
}

type apkRemovalWitnessHead struct {
	Schema         string `json:"schema"`
	Transaction    string `json:"transaction"`
	Sequence       uint64 `json:"sequence"`
	PreviousSHA256 string `json:"previous_sha256"`
	ReceiptSHA256  string `json:"receipt_sha256"`
}

// One serialized original supervisor owns this object. It is intentionally not
// reconstructed from its JSON, a caller digest or the archival producer store.
// Existing archival and manager receipt formats remain unchanged.
type apkRemovalWitness struct {
	owner        *apkRemovalWitness
	mu           sync.Mutex
	session      *apkRemovalSupervisorSession
	store        *apkRemovalStore
	journal      *apkRemovalKeeperJournal
	head         *os.File
	headIdentity apkTransitionIdentity
	headRaw      []byte
	transaction  string
	intent       apkRemovalWitnessReceipt
	sequence     uint64
	tail         string
	challenges   map[string]bool
	committed    bool
	terminal     bool
	failed       bool
	closed       bool
}

// Handle is reached only by the original session's credential-bearing receive
// loop. Receipt or checkpoint failure permanently refuses this writer and leaves
// all pending bytes as debt. The session still owns full family abort/reaping.
func (w *apkRemovalWitness) Handle(ctx context.Context, session *apkRemovalSupervisorSession, request apkRemovalWitnessRequest) (_ apkRemovalWitnessResponse, result error) {
	var empty apkRemovalWitnessResponse
	if w == nil {
		return empty, errors.New("APK witness is absent")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() {
		if result != nil {
			w.failed = true
		}
	}()
	if w.owner != w || session == nil || session != w.session || w.closed || w.failed || w.terminal || ctx == nil {
		return empty, errors.New("APK witness lost its original serialized supervisor owner")
	}
	// Detach all byte slices from the caller before any guard or publication.
	// The real transport decodes a bounded packet, but this boundary does not
	// borrow mutable request memory across the retained owner's checks.
	requestRaw, err := apkExecutionJSON(request)
	if err != nil || len(requestRaw) > apkRemovalWitnessPacketLimit {
		return empty, errors.Join(errors.New("APK witness request exceeds its fixed packet bound"), err)
	}
	var detached apkRemovalWitnessRequest
	if err := decodeAPKTransitionJSON(requestRaw, &detached); err != nil {
		return empty, err
	}
	request = detached
	terminal := request.Operation == "terminal"
	if err := w.checkPeer(ctx, terminal); err != nil {
		return empty, err
	}
	if err := w.check(ctx); err != nil {
		return empty, err
	}
	if err := w.validateRequest(request); err != nil {
		return empty, err
	}
	// Consumption precedes every possible publication. A retry after an
	// interrupted request cannot turn an unconfirmed write into a second grant.
	w.challenges[request.Challenge] = true
	if request.Operation == "intent" {
		if err := w.begin(ctx, request); err != nil {
			return empty, err
		}
	}
	r := w.intent
	r.Operation, r.Challenge = request.Operation, request.Challenge
	r.Sequence, r.PreviousSHA256 = request.Sequence, request.PreviousSHA256
	r.Intent = nil
	r.Phase = bytes.Clone(request.Phase)
	if request.Operation == "intent" {
		r.Intent = cloneAPKRemovalWitnessIntent(request.Intent)
	}
	raw, err := apkExecutionJSON(r)
	if err != nil || len(raw) > apkRemovalWitnessPacketLimit {
		return empty, errors.Join(errors.New("APK witness receipt exceeds its fixed bound"), err)
	}
	if err := w.publishReceipt(ctx, r, raw, terminal); err != nil {
		return empty, err
	}
	w.sequence, w.tail = request.Sequence, apkTransitionDigest(raw)
	w.committed = w.committed || request.Operation == "commit"
	w.terminal = terminal
	if err := w.check(ctx); err != nil {
		return empty, err
	}
	if err := w.checkPeer(ctx, terminal); err != nil {
		return empty, err
	}
	return apkRemovalWitnessResponse{
		Schema: apkRemovalWitnessResponseSchema, Operation: request.Operation,
		Challenge: request.Challenge, Sequence: w.sequence, PreviousSHA256: request.PreviousSHA256,
		ReceiptSHA256: w.tail, HeadSHA256: apkTransitionDigest(w.headRaw),
		Transaction: w.transaction, Committed: request.Operation == "commit",
	}, nil
}

func (w *apkRemovalWitness) checkPeer(ctx context.Context, terminal bool) error {
	if w == nil || w.session == nil || ctx == nil {
		return errors.New("APK witness has no original supervisor peer")
	}
	if terminal {
		return w.session.revalidateWitnessTerminalPeer(ctx)
	}
	return w.session.revalidateWitnessPeer(ctx)
}

func (w *apkRemovalWitness) validateRequest(r apkRemovalWitnessRequest) error {
	raw, err := apkExecutionJSON(r)
	if err != nil || len(raw) > apkRemovalWitnessPacketLimit || r.Schema != apkRemovalWitnessRequestSchema || !validSHA256(r.Challenge) || w.challenges[r.Challenge] || r.Sequence != w.sequence+1 || r.Sequence > apkRemovalWitnessMaximumRecords || r.PreviousSHA256 != w.tail {
		return errors.Join(errors.New("APK witness request is stale, repeated, oversized or out of order"), err)
	}
	if r.Operation == "intent" {
		if w.sequence != 0 || r.Intent == nil || len(r.Phase) != 0 {
			return errors.New("APK witness intent requires its unused original phase")
		}
		return validateAPKRemovalWitnessIntent(r.Intent, w.session)
	}
	if w.sequence == 0 || r.Intent != nil || len(r.Phase) == 0 || len(r.Phase) > apkRemovalWitnessPhaseLimit {
		return errors.New("APK witness phase lacks its original intent or exact bounded bytes")
	}
	switch r.Operation {
	case "commit":
		if w.sequence != 1 || w.committed {
			return errors.New("APK witness commit is one-shot")
		}
	case "progress":
		if !w.committed {
			return errors.New("APK witness progress cannot precede its durable commit")
		}
	case "terminal":
		// The actual original family is reaped before this receipt. Terminal
		// still records retained debt, never complete removal or restoration.
	default:
		return errors.New("APK witness operation is unsupported")
	}
	return nil
}

func (w *apkRemovalWitness) begin(ctx context.Context, request apkRemovalWitnessRequest) error {
	if w.store != nil || w.journal != nil || w.head != nil {
		return errors.New("APK witness namespace creation is one-shot")
	}
	if err := w.checkPeer(ctx, false); err != nil {
		return err
	}
	var err error
	w.store, err = createAPKRemovalWitnessStore(ctx, "/")
	if err != nil {
		return err
	}
	if err := w.store.claimEmpty(ctx); err != nil {
		return err
	}
	if err := w.checkPeer(ctx, false); err != nil {
		return err
	}
	var producer apkRemovalArchivalProducerIntent
	if err := decodeAPKTransitionJSON(request.Intent.ProducerIntent, &producer); err != nil {
		return err
	}
	witnessInfo, err := w.store.directories[3].file.Stat()
	if err != nil {
		return err
	}
	witnessIdentity := apkRemovalHostIdentity(witnessInfo)
	if witnessIdentity.Device == producer.Store.Device && witnessIdentity.Inode == producer.Store.Inode {
		return errors.New("APK witness root must be independently pinned from archival storage")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	w.transaction = "attempt-" + hex.EncodeToString(nonce[:])
	plan, err := apkRemovalBarrierPlanDigest(w.session.plan)
	if err != nil {
		return err
	}
	w.intent = apkRemovalWitnessReceipt{
		Schema: apkRemovalWitnessReceiptSchema, Transaction: w.transaction,
		PlanSHA256: plan, CandidateSHA256: apkTransitionDigest(request.Intent.Candidate),
		BootID: w.session.plan.Original.BootID, Outside: w.session.outside,
		Supervisor: w.session.supervisor, Keeper: w.session.keeper,
		Native: w.session.native, Helper: w.session.helper, RecoveryRequired: true,
	}
	w.journal, err = newAPKRemovalProducerJournal(ctx, w.store.paths[3], w.store.directories[3], w.transaction)
	if err != nil {
		return err
	}
	return w.createHead(ctx)
}

func cloneAPKRemovalWitnessIntent(source *apkRemovalWitnessIntentRequest) *apkRemovalWitnessIntentRequest {
	if source == nil {
		return nil
	}
	return &apkRemovalWitnessIntentRequest{Candidate: bytes.Clone(source.Candidate), ProducerIntent: bytes.Clone(source.ProducerIntent), ProducerPrepared: bytes.Clone(source.ProducerPrepared)}
}

func validateAPKRemovalWitnessIntent(source *apkRemovalWitnessIntentRequest, session *apkRemovalSupervisorSession) error {
	if session == nil {
		return errors.New("APK witness source requires its original live supervisor session")
	}
	return validateAPKRemovalWitnessIntentData(source, session.plan, session.outside, session.keeper, session.helper)
}

// Static byte consistency is also checked by read-only discovery. This helper
// never constructs a live session or returns a callable capability.
func validateAPKRemovalWitnessIntentData(source *apkRemovalWitnessIntentRequest, plan apkRemovalBarrierPlan, outside, keeper, helper apkNativeProcess) error {
	if source == nil || len(source.Candidate) == 0 || len(source.ProducerIntent) == 0 || len(source.ProducerPrepared) == 0 || len(source.Candidate)+len(source.ProducerIntent)+len(source.ProducerPrepared) > 64<<10 {
		return errors.New("APK witness requires the exact bounded original preparation bytes")
	}
	var candidate apkRemovalKeeperJournalRecord
	var intent apkRemovalArchivalProducerIntent
	var prepared apkRemovalArchivalProducerPrepared
	for _, input := range []struct {
		raw   []byte
		value any
	}{{source.Candidate, &candidate}, {source.ProducerIntent, &intent}, {source.ProducerPrepared, &prepared}} {
		if err := decodeAPKTransitionJSON(input.raw, input.value); err != nil {
			return err
		}
		raw, err := apkExecutionJSON(input.value)
		if err != nil || !bytes.Equal(raw, input.raw) {
			return errors.Join(errors.New("APK witness original bytes are not canonical"), err)
		}
	}
	if err := validateAPKRemovalKeeperJournalRecord(candidate); err != nil {
		return err
	}
	if candidate.Schema != apkRemovalKeeperDormantJournalSchema || !reflect.DeepEqual(candidate.Plan, plan) || candidate.Keeper != keeper || candidate.Helper != helper {
		return errors.New("APK witness candidate differs from the actual original supervisor family")
	}
	digest := apkTransitionDigest(source.Candidate)
	if intent.Schema != apkRemovalArchivalProducerSchema || intent.CandidateSHA256 != digest || intent.ManagerDirectory != "manager-"+digest || intent.OriginalDirectory != "original" || intent.Observer != outside || intent.BootID != plan.Original.BootID || intent.Store.Inode == 0 || intent.StoreMountID == 0 || intent.ConsumerExclusion || intent.RecoveryAuthorized || intent.HookAcknowledgmentAuthorized {
		return errors.New("APK witness cannot reinterpret archival intent as mutation authority")
	}
	names := []string{"candidate.json", "intent.json", "syswarden-core.created.json", "syswarden-core.acquired.json", "syswarden-firewall.created.json", "syswarden-firewall.acquired.json"}
	if intent.ManagerReceipts.Schema != apkRemovalManagerReceiptSchema || len(intent.ManagerReceipts.Leaves) != len(names) {
		return errors.New("APK witness requires the exact complete acquired manager prefix")
	}
	for i, name := range names {
		leaf := intent.ManagerReceipts.Leaves[i]
		if leaf.Name != name || !validSHA256(leaf.SHA256) || i == 0 && leaf.SHA256 != digest {
			return errors.New("APK witness manager prefix is incomplete or reordered")
		}
	}
	marker := apkRemovalArchivalProducerBinding{Schema: apkRemovalArchivalProducerSchema, Directory: apkRemovalArchivalProducerPrefix + digest, CandidateSHA256: digest, IntentSHA256: apkTransitionDigest(source.ProducerIntent), CleanupRequired: true}
	markerRaw, err := apkExecutionJSON(marker)
	if err != nil {
		return err
	}
	j := &apkRemovalKeeperJournal{record: candidate}
	expected := j.releaseLeaves()
	expected[apkRemovalArchivalOnlyLeaf] = apkRemovalReleaseLeaf{apkTransitionDigest(markerRaw), apkRemovalManagerReceiptLimit}
	expected["original.snapshot"] = apkRemovalReleaseLeaf{candidate.Plan.SnapshotSHA256, apkRemovalSnapshotLimit}
	expected[apkRemovalHostLeaf] = apkRemovalReleaseLeaf{candidate.OriginalHostSHA256, apkRemovalHostLimit}
	expected[apkRemovalDormantServicesLeaf] = apkRemovalReleaseLeaf{candidate.OriginalDormantServicesSHA256, apkRemovalDormantServicesLimit}
	expected["original.json"] = apkRemovalReleaseLeaf{digest, apkRemovalManagerReceiptLimit}
	want := apkRemovalArchivalProducerPrepared{Schema: apkRemovalArchivalProducerSchema, IntentSHA256: marker.IntentSHA256, CandidateSHA256: digest, OriginalPayloadSHA256: candidate.OriginalPayloadSHA256, CleanupRequired: true}
	for name, leaf := range expected {
		want.OriginalLeaves = append(want.OriginalLeaves, apkRemovalManagerReceiptLeaf{Name: name, SHA256: leaf.digest})
	}
	sort.Slice(want.OriginalLeaves, func(i, j int) bool { return want.OriginalLeaves[i].Name < want.OriginalLeaves[j].Name })
	if !reflect.DeepEqual(prepared, want) {
		return errors.New("APK witness prepared record differs from its immutable original bindings")
	}
	return nil
}

func apkRemovalWitnessReceiptName(sequence uint64) string {
	return fmt.Sprintf("%020d.json", sequence)
}

func (w *apkRemovalWitness) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.owner != w {
		return errors.New("APK witness copy cannot close original descriptor custody")
	}
	if w.closed {
		return nil
	}
	w.closed = true
	var result error
	if w.head != nil {
		result = errors.Join(result, w.head.Close())
	}
	if w.journal != nil {
		result = errors.Join(result, w.journal.Close())
	}
	if w.store != nil {
		result = errors.Join(result, w.store.Close())
	}
	return result
}
