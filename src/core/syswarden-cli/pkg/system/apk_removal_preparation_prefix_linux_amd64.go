//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
)

const apkPrefixRequestSchema = "syswarden-apk-preparation-prefix-request/v1"
const apkPrefixResponseSchema = "syswarden-apk-preparation-prefix-response/v1"
const apkPrefixReceiptSchema = "syswarden-apk-preparation-prefix-receipt/v1"

type apkPrefixRequest struct {
	Schema         string                         `json:"schema"`
	Operation      string                         `json:"operation"`
	Challenge      string                         `json:"challenge"`
	Sequence       uint64                         `json:"sequence"`
	PreviousSHA256 string                         `json:"previous_sha256"`
	Count          int                            `json:"count"`
	Index          int                            `json:"index"`
	Images         [3]nativeActivationRuntimeFile `json:"images"`
}
type apkPrefixReceipt struct {
	Schema              string                         `json:"schema"`
	Transaction         string                         `json:"transaction"`
	Sequence            uint64                         `json:"sequence"`
	PreviousSHA256      string                         `json:"previous_sha256"`
	ScopeSHA256         string                         `json:"scope_sha256"`
	Original            apkRemovalStoppedOriginalOffer `json:"original_snapshot"`
	Request             apkPrefixRequest               `json:"request"`
	TerminalRestoration bool                           `json:"terminal_restoration"`
	NativeResume        bool                           `json:"native_resume"`
	PackageErase        bool                           `json:"package_erase"`
	HookAcknowledgment  bool                           `json:"hook_acknowledgment"`
}

// This state describes only published exact observations; it is not an owner.
type apkPrefixState struct {
	count           int
	rows            [3]nativeActivationRuntimeFile
	phases          [3]string
	begun, terminal bool
}

func (s *apkPrefixState) advance(scope apkRemovalPreparationScope, r apkPrefixRequest) error {
	if len(scope.Images) != 3 || scope.Purpose != apkRemovalAbsentImagePurpose || s.count < 1 || s.count > 3 || r.Count != s.count || s.terminal {
		return errors.New("APK prefix recovery differs from its exact bounded profile")
	}
	if r.Operation == "prefix-begin" {
		if s.begun || r.Index != -1 || r.Images != s.rows {
			return errors.New("APK prefix begin changed its settled physical observations")
		}
		s.begun = true
		return nil
	}
	if !s.begun {
		return errors.New("APK prefix progress precedes original reconciliation intent")
	}
	if r.Operation == "prefix-terminal" {
		if r.Index != -1 || r.Images != s.rows {
			return errors.New("APK prefix terminal changed its exact physical observations")
		}
		for i, phase := range s.phases {
			want := "untouched"
			if i < s.count {
				want = "restored"
			}
			if phase != want {
				return errors.New("APK prefix terminal retains unfinished original modes")
			}
		}
		s.terminal = true
		return nil
	}
	i := r.Index
	if i < 0 || i >= s.count {
		return errors.New("APK prefix restoration cannot change an untouched suffix")
	}
	for n := 0; n < 3; n++ {
		if n != i && r.Images[n] != s.rows[n] {
			return errors.New("APK prefix progress changed another original image")
		}
		if n > i && n < s.count && s.phases[n] != "restored" || n < i && s.phases[n] != "fenced" || n >= s.count && s.phases[n] != "untouched" {
			return errors.New("APK prefix restoration is not in exact reverse order")
		}
	}
	switch r.Operation {
	case "prefix-restore-intent":
		if s.phases[i] != "fenced" || r.Images[i] != s.rows[i] {
			return errors.New("APK prefix restore intent lacks its exact settled fence")
		}
		s.phases[i] = "restore-authorized"
	case "prefix-restored":
		if s.phases[i] != "restore-authorized" || !apkRemovalPreparationModeEffect(s.rows[i], r.Images[i], scope.Images[i].Original.Identity.Mode) {
			return errors.New("APK prefix restored observation exceeds its exact original mode")
		}
		s.rows[i] = r.Images[i]
		s.phases[i] = "restored"
	default:
		return errors.New("APK prefix operation is outside its distinct recovery contract")
	}
	return nil
}
func newAPKPrefixState(scope apkRemovalPreparationScope, old apkRemovalPreparationJournalState) (apkPrefixState, error) {
	var s apkPrefixState
	if len(scope.Images) != 3 || scope.Purpose != apkRemovalAbsentImagePurpose || old.managersAuthorized || old.managers != [2]string{} || old.managerRows != [2]apkRemovalManagerMutexRecord{} {
		return s, errors.New("APK prefix recovery cannot reinterpret manager state")
	}
	for i := 0; i < 3; i++ {
		if old.images[i] == "fenced" && s.count == i && apkRemovalPreparationModeEffect(scope.Images[i].Original, old.imageRows[i], scope.Images[i].FencedMode) {
			s.count++
			s.rows[i] = old.imageRows[i]
			s.phases[i] = "fenced"
			continue
		}
		if old.images[i] != "" || old.imageRows[i] != (nativeActivationRuntimeFile{}) {
			return apkPrefixState{}, errors.New("APK prefix recovery includes an unsettled or unordered original image")
		}
		s.rows[i] = scope.Images[i].Original
		s.phases[i] = "untouched"
	}
	if s.count < 1 || s.count > 3 {
		return apkPrefixState{}, errors.New("APK prefix recovery requires one to three exactly settled fences")
	}
	return s, nil
}

type apkPrefixStore struct {
	owner *apkPrefixStore
	store *apkRemovalPreparationStore
	state apkPrefixState
}
type apkPrefixPending struct {
	request                      apkPrefixRequest
	raw                          []byte
	delivered, consumed, settled bool
	response                     *apkRemovalDispatchReceived
	failure                      error
}
type apkPrefixKeeper struct {
	owner                   *apkPrefixKeeper
	journal                 *apkRemovalPreparationJournal
	preparation             *apkRemovalExecutionPreparation
	count                   int
	begun, terminal, failed bool
	pending                 *apkPrefixPending
}

func (j *apkRemovalPreparationJournal) validatePrefix(ctx context.Context, c *apkRemovalConsumerCustody, index int, phase string) (int, [3]nativeActivationRuntimeFile, error) {
	var empty [3]nativeActivationRuntimeFile
	if j == nil || j.owner != j || c == nil || !c.original() || j.consumers != c || c.preparation == nil || !c.preparation.originalAbsent(c) || c.preparation.journal != j || c.preparation.intent != j.intent || !j.sameScope(c.preparation.scope) || j.closed || j.intent == nil || !j.intent.claimed || j.intent.consumers != c || ctx == nil {
		return 0, empty, errors.New("APK prefix recovery lost its original keeper generation")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return 0, empty, errors.New("APK prefix recovery requires finite original approval")
	}
	if err := j.intent.validate(ctx, c); err != nil {
		return 0, empty, err
	}
	return c.preparation.journalPrefixObservation(ctx, c, index, phase)
}
func (j *apkRemovalPreparationJournal) BeginPrefixRecovery(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if j == nil {
		return errors.New("APK prefix recovery lacks its original journal")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	count, images, err := j.validatePrefix(ctx, c, -1, "begin")
	if err != nil {
		return err
	}
	if count < 1 || count > 3 || j.prefix != nil || j.noEffect != nil || j.retirement != nil || j.pending != nil || j.ordinaryUnsettled || j.terminal || j.sequence != uint64(1+2*count) {
		return errors.New("APK prefix recovery requires its exact settled fenced prefix")
	}
	p := &apkPrefixKeeper{journal: j, preparation: c.preparation, count: count}
	p.owner = p
	j.prefix = p
	return j.exchangePrefix(ctx, apkPrefixRequest{Operation: "prefix-begin", Count: count, Index: -1, Images: images}, "begin")
}
func (j *apkRemovalPreparationJournal) prefixProgress(ctx context.Context, c *apkRemovalConsumerCustody, index int, expected nativeActivationRuntimeFile, phase, operation string) error {
	if j == nil {
		return errors.New("APK prefix progress lacks its original journal")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	count, images, err := j.validatePrefix(ctx, c, index, phase)
	if err != nil {
		return err
	}
	if index < 0 || index >= count || images[index] != expected {
		return errors.New("APK prefix progress differs from its actual original descriptor")
	}
	return j.exchangePrefix(ctx, apkPrefixRequest{Operation: operation, Count: count, Index: index, Images: images}, phase)
}
func (j *apkRemovalPreparationJournal) AuthorizePrefixRestore(ctx context.Context, c *apkRemovalConsumerCustody, index int, expected nativeActivationRuntimeFile) error {
	return j.prefixProgress(ctx, c, index, expected, "before-restore", "prefix-restore-intent")
}
func (j *apkRemovalPreparationJournal) RecordPrefixRestored(ctx context.Context, c *apkRemovalConsumerCustody, index int, actual nativeActivationRuntimeFile) error {
	return j.prefixProgress(ctx, c, index, actual, "after-restore", "prefix-restored")
}
func (j *apkRemovalPreparationJournal) FinishPrefixRecovery(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if j == nil {
		return errors.New("APK prefix terminal lacks its original journal")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	count, images, err := j.validatePrefix(ctx, c, -1, "terminal")
	if err != nil {
		return err
	}
	return j.exchangePrefix(ctx, apkPrefixRequest{Operation: "prefix-terminal", Count: count, Index: -1, Images: images}, "terminal")
}

// Caller holds j.mu. This protocol is separately one-shot at each original
// monotonic phase and never clears the failed normal preparation state.
func (j *apkRemovalPreparationJournal) exchangePrefix(ctx context.Context, request apkPrefixRequest, phase string) (result error) {
	p := j.prefix
	if p == nil || p.owner != p || p.journal != j || p.preparation != j.consumers.preparation || p.pending != nil || p.failed || p.terminal || request.Count != p.count {
		return errors.New("APK prefix exchange cannot replay or replace original progress")
	}
	defer func() {
		if result != nil {
			p.failed = true
			j.failed = true
		}
	}()
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return err
	}
	request.Schema = apkPrefixRequestSchema
	request.Challenge = challenge
	request.Sequence = j.sequence + 1
	request.PreviousSHA256 = j.tail
	raw, err := apkExecutionJSON(request)
	if err != nil {
		return err
	}
	n := &apkPrefixPending{request: request, raw: raw}
	p.pending = n
	c := j.consumers
	if err := validateAPKRemovalProcessHandle(ctx, c.kept.supervisorHandle, c.launch.supervisor); err != nil {
		n.failure = err
		return err
	}
	n.delivered, err = sendAPKRemovalDispatchPacketOutcome(ctx, c.launch.socket, raw, nil)
	if err != nil {
		n.failure = err
		return err
	}
	if err := j.settlePrefix(ctx); err != nil {
		return err
	}
	_, _, err = j.validatePrefix(ctx, c, request.Index, phase)
	return err
}
func (j *apkRemovalPreparationJournal) settlePrefix(ctx context.Context) error {
	p := j.prefix
	if p == nil || p.pending == nil {
		return nil
	}
	n := p.pending
	if p.owner != p || p.journal != j || j.consumers == nil || p.preparation != j.consumers.preparation {
		return errors.New("APK prefix settlement lost its original packet owner")
	}
	if !n.delivered {
		n.settled = true
		p.pending = nil
		return n.failure
	}
	c := j.consumers
	if !n.consumed {
		packet, consumed, err := receiveAPKRemovalDispatchPacketInventoryOutcome(ctx, c.launch.socket, c.launch.supervisor, c.kept.supervisorHandle, []int{0})
		n.response, n.consumed = packet, consumed
		n.failure = errors.Join(n.failure, err)
		if !consumed {
			return n.failure
		}
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(n.failure, err)
	}
	if err := validateAPKRemovalProcessHandle(ctx, c.kept.supervisorHandle, c.launch.supervisor); err != nil {
		return errors.Join(n.failure, err)
	}
	if n.response == nil {
		n.settled = true
		p.pending = nil
		return errors.Join(errors.New("APK prefix response lacks admitted original credentials"), n.failure)
	}
	var response apkRemovalPreparationJournalResponse
	err := decodeAPKTransitionJSON(n.response.raw, &response)
	canonical, canonicalErr := apkExecutionJSON(response)
	closeErr := n.response.Close()
	n.settled = true
	p.pending = nil
	request := n.request
	if err != nil || canonicalErr != nil || closeErr != nil || !bytes.Equal(canonical, n.response.raw) || response.Schema != apkPrefixResponseSchema || response.Operation != request.Operation || response.Challenge != request.Challenge || response.Sequence != request.Sequence || response.PreviousSHA256 != request.PreviousSHA256 || response.Transaction != j.transaction || !validSHA256(response.ReceiptSHA256) || !validSHA256(response.HeadSHA256) {
		return errors.Join(errors.New("APK prefix response differs from its original monotonic request"), n.failure, err, canonicalErr, closeErr)
	}
	j.sequence, j.tail = response.Sequence, response.ReceiptSHA256
	if request.Operation == "prefix-begin" {
		p.begun = true
	}
	if request.Operation == "prefix-terminal" {
		p.terminal = true
		j.terminal = true
	}
	return n.failure
}

// These getters are serialized by the concrete preparation owner, including
// callers which already hold j.mu. They grant no independent effect authority.
func (j *apkRemovalPreparationJournal) prefixAcknowledged(c *apkRemovalConsumerCustody, p *apkRemovalExecutionPreparation) (int, error) {
	if j == nil || j.owner != j || c == nil || !c.original() || j.consumers != c || p == nil || p.owner != p || c.preparation != p || p.journal != j || p.intent != j.intent {
		return 0, errors.New("APK prefix acknowledgment lacks its original preparation")
	}
	r := j.prefix
	if r == nil || r.owner != r || r.journal != j || r.preparation != p || !r.begun || r.count < 1 || r.count > 3 {
		return 0, errors.New("APK prefix original begin response is not acknowledged")
	}
	return r.count, nil
}
func (j *apkRemovalPreparationJournal) prefixTerminalAcknowledged(c *apkRemovalConsumerCustody, p *apkRemovalExecutionPreparation) bool {
	count, err := j.prefixAcknowledged(c, p)
	return err == nil && count >= 1 && count <= 3 && j.prefix.terminal && j.prefix.pending == nil && j.terminal && j.sequence == 3+4*uint64(count)
}

func handleAPKPrefixRequest(ctx context.Context, b *apkRemovalGuardedSupervisorBootstrap, stop *apkRemovalFamilyLockStop, raw []byte) ([]byte, error) {
	var request apkPrefixRequest
	if len(raw) == 0 || len(raw) > apkRemovalPreparationPacketLimit {
		return nil, errors.New("APK prefix request exceeds its bound")
	}
	if err := decodeAPKTransitionJSON(raw, &request); err != nil {
		return nil, err
	}
	canonical, err := apkExecutionJSON(request)
	if err != nil || !bytes.Equal(canonical, raw) || b == nil || b.owner != b || b.preparationStore == nil {
		return nil, errors.Join(errors.New("APK prefix packet cannot construct original supervisor custody"), err)
	}
	return b.preparationStore.handlePrefix(ctx, b, stop, request)
}
func (w *apkRemovalPreparationStore) handlePrefix(ctx context.Context, b *apkRemovalGuardedSupervisorBootstrap, stop *apkRemovalFamilyLockStop, request apkPrefixRequest) (raw []byte, result error) {
	if w == nil {
		return nil, errors.New("APK prefix recovery lacks original supervisor store")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.owner != w || w.bootstrap != b || w.stop != stop || w.failed || w.closed || w.terminal || w.noEffect != nil || w.retirement != nil {
		return nil, errors.New("APK prefix recovery cannot adopt refused original state")
	}
	defer func() {
		if result != nil {
			w.failed = true
		}
	}()
	if err := w.checkPeer(ctx, false); err != nil {
		return nil, err
	}
	if err := w.check(ctx); err != nil {
		return nil, err
	}
	if request.Schema != apkPrefixRequestSchema || request.Sequence != w.sequence+1 || request.PreviousSHA256 != w.tail || !validSHA256(request.Challenge) || w.challenges[request.Challenge] {
		return nil, errors.New("APK prefix request repeats or detaches its original journal tail")
	}
	if w.prefix == nil {
		if request.Operation != "prefix-begin" {
			return nil, errors.New("APK prefix progress precedes original reconciliation intent")
		}
		state, err := newAPKPrefixState(w.scope, w.state)
		if err != nil {
			return nil, err
		}
		if state.count < 1 || state.count > 3 || w.sequence != 1+2*uint64(state.count) {
			return nil, errors.New("APK prefix original receipt count differs")
		}
		p := &apkPrefixStore{store: w, state: state}
		p.owner = p
		w.prefix = p
	}
	p := w.prefix
	if p.owner != p || p.store != w {
		return nil, errors.New("APK prefix progress lost original store association")
	}
	next := p.state
	if err := next.advance(w.scope, request); err != nil {
		return nil, err
	}
	w.challenges[request.Challenge] = true
	receipt := apkPrefixReceipt{Schema: apkPrefixReceiptSchema, Transaction: w.transaction, Sequence: request.Sequence, PreviousSHA256: w.tail, ScopeSHA256: w.scopeDigest, Original: b.original.offer, Request: request, TerminalRestoration: next.terminal}
	raw, err := apkExecutionJSON(receipt)
	if err != nil || len(raw) > apkRemovalPreparationPacketLimit {
		return nil, errors.Join(errors.New("APK prefix receipt exceeds its bound"), err)
	}
	if err := w.publishReceiptBytes(ctx, request.Sequence, w.tail, raw, false); err != nil {
		return nil, err
	}
	w.sequence, w.tail, w.terminal = request.Sequence, apkTransitionDigest(raw), next.terminal
	p.state = next
	if err := w.check(ctx); err != nil {
		return nil, err
	}
	if err := w.checkPeer(ctx, false); err != nil {
		return nil, err
	}
	return apkExecutionJSON(apkRemovalPreparationJournalResponse{Schema: apkPrefixResponseSchema, Operation: request.Operation, Challenge: request.Challenge, Sequence: w.sequence, PreviousSHA256: request.PreviousSHA256, ReceiptSHA256: w.tail, HeadSHA256: apkTransitionDigest(w.headRaw), Transaction: w.transaction})
}
