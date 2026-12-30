package integrity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

var (
	ErrPending = errors.New("file integrity approval requires exactly one outstanding proposal")
	ErrExpired = errors.New("file integrity approval outside its validity interval")
	ErrChanged = errors.New("file integrity observations changed during review")
	ErrAudit   = errors.New("file integrity audit unavailable, reconcile before retrying")
)

// Session serializes approval and journal progress. All copies share the same
// state. Losing the session discards the challenge, never approves a proposal.
type Session struct{ state *sessionState }

type sessionState struct {
	binding        *rootBinding
	stopped        bool
	mu             sync.Mutex
	authority      Authority
	approvalFiles  []File
	head           Head
	log            *journal.Segment
	cursor         contracts.JournalCursor
	pending        []byte
	proposedAt     time.Time
	deadline       time.Time
	approvedAt     time.Time
	approvalCursor contracts.JournalCursor
	failed         bool
	now            func() time.Time
}

// NewSession requires independent protected state and exclusive use of the
// append cursor. The caller retains the segment and owns durable recovery.
// A successful approval consumes the session. Start the next one only after
// committing and independently resolving the updated head and journal state.
func NewSession(authority Authority, before Head, log *journal.Segment, cursor contracts.JournalCursor) (Session, error) {
	if err := authority.check(before); err != nil {
		return Session{}, err
	}
	if err := verifyAudit(log, cursor, authority.Scope.Identity); err != nil {
		return Session{}, err
	}
	authority.Scope.Paths = slices.Clone(authority.Scope.Paths)
	authority.PublicKey = bytes.Clone(authority.PublicKey)
	return Session{&sessionState{authority: authority, head: before, log: log, cursor: cursor, now: time.Now}}, nil
}

// Current reports the accepted head and position while the caller still
// holds the same live writer. Read it before freezing or transferring custody.
func (s Session) Current() (Head, contracts.JournalCursor, error) {
	if s.state == nil {
		return Head{}, contracts.JournalCursor{}, ErrAudit
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := st.checkAudit(); err != nil {
		return Head{}, contracts.JournalCursor{}, err
	}
	return st.head, st.cursor, nil
}

// Losing audit custody consumes any outstanding approval, including on a
// read of Current. Never issue or accept a challenge on an old cursor.
func (st *sessionState) checkAudit() error {
	if st.failed {
		return ErrAudit
	}
	if err := verifyAudit(st.log, st.cursor, st.authority.Scope.Identity); err != nil {
		st.failed = true
		st.pending = nil
		return err
	}
	return nil
}

// This is the decision instant. Synchronization may finish later, but it
// cannot change the timestamp evaluated against the approval window.
func (st *sessionState) recordAt(at time.Time, code string, reference [32]byte) error {
	cursor, err := appendAudit(st.log, st.cursor, at.UTC(), code, reference)
	if err != nil {
		st.failed = true
		st.pending = nil
		return errors.Join(ErrAudit, err)
	}
	st.cursor = cursor
	return nil
}

// Only the fixed decision and an opaque reference to the original proposal
// enter the journal. Never serialize attacker-supplied bytes or error messages.
func (st *sessionState) refuse(code string, cause error) error {
	ref := sha256.Sum256([]byte(st.head.RecordSHA256))
	if st.pending != nil {
		ref = sha256.Sum256(st.pending)
	}
	st.pending = nil
	return errors.Join(cause, st.recordAt(st.now(), code, ref))
}

func (st *sessionState) observe(ctx context.Context, root *os.File) ([]File, error) {
	if ctx == nil {
		return nil, st.refuse("baseline_unavailable", ErrCaptureScope)
	}
	if err := st.checkLocation(); err != nil {
		return nil, err
	}
	actual, files, err := st.binding.capture(ctx, root, st.authority.Scope, false)
	if lost := st.checkLocation(); lost != nil {
		return nil, lost
	}
	if err != nil {
		if errors.Is(err, ErrCaptureScope) {
			return nil, st.refuse("baseline_ambiguous", err)
		}
		if errors.Is(err, ErrCaptureChanged) {
			return nil, st.refuse("baseline_changed", err)
		}
		return nil, st.refuse("baseline_unavailable", err)
	}
	if actual != st.authority.Scope.Root {
		return nil, st.refuse("baseline_ambiguous", ErrCaptureScope)
	}
	if st.approvalFiles != nil && !slices.Equal(files, st.approvalFiles) {
		return nil, st.refuse("baseline_changed", ErrChanged)
	}
	return files, nil
}

// Scope paths and public key are the two slices borrowed from the current
// authority. During capture a caller callback could reuse either buffer.
// The session holds independent copies from the original enrollment.
func (st *sessionState) sameAuthorityInputs(current Authority) bool {
	return bytes.Equal(current.PublicKey, st.authority.PublicKey) &&
		slices.Equal(current.Scope.Paths, st.authority.Scope.Paths)
}

// Propose captures an exact private review document without changing trust.
// A second proposal invalidates the first. Starting again requires a new
// observation and challenge. Resolve current authority before each proposal.
// No package transaction can supply approval.
func (s Session) Propose(ctx context.Context, root *os.File, current Authority) ([]byte, error) {
	st := s.state
	if st == nil {
		return nil, ErrAudit
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := st.checkAudit(); err != nil {
		return nil, err
	}
	if st.stopped {
		return nil, ErrCaptureChanged
	}
	if st.pending != nil || !st.approvedAt.IsZero() {
		return nil, st.refuse("baseline_ambiguous", ErrPending)
	}
	a := st.authority
	if err := current.check(st.head); err != nil {
		return nil, st.refuse("baseline_rejected", err)
	}
	if current.OperatorID != a.OperatorID || current.KeyID != a.KeyID || !bytes.Equal(current.PublicKey, a.PublicKey) {
		return nil, st.refuse("baseline_rejected", ErrApproval)
	}
	// Retain the monotonic deadline as well as the signed wall-clock interval.
	issued := st.now()
	start := issued.UTC()
	if start.Before(current.From) || !start.Before(current.Until) {
		return nil, st.refuse("baseline_expired", ErrExpired)
	}
	if start.Before(a.From) || !start.Before(a.Until) {
		return nil, st.refuse("baseline_expired", ErrExpired)
	}
	files, err := st.observe(ctx, root)
	if err != nil {
		return nil, err
	}
	var challenge [32]byte
	if _, err = rand.Read(challenge[:]); err != nil {
		return nil, st.refuse("baseline_unavailable", err)
	}
	duration := min(ApprovalLifetime, a.Until.Sub(start), current.Until.Sub(start))
	end := start.Add(duration)
	deadline := issued.Add(duration)
	action := "replace"
	if st.head.Generation == 0 {
		action = "create"
	}
	doc, err := json.Marshal(Statement{
		Schema: BaselineSchema, Operation: action, Identity: a.Scope.Identity, RootID: a.Scope.RootID, Root: a.Scope.Root,
		ScopeSHA256: st.head.ScopeSHA256, Generation: strconv.FormatUint(st.head.Generation+1, 10), PreviousSHA256: st.head.RecordSHA256,
		OperatorID: a.OperatorID, KeyID: a.KeyID, SignerSHA256: fingerprint(a.PublicKey), Challenge: hex.EncodeToString(challenge[:]),
		IssuedAt: start.Format(time.RFC3339Nano), ExpiresAt: end.UTC().Format(time.RFC3339Nano), Files: files,
	})
	if err != nil {
		return nil, st.refuse("baseline_ambiguous", ErrInvalidBaseline)
	}
	if _, err = DecodeStatement(doc); err != nil {
		return nil, st.refuse("baseline_ambiguous", err)
	}
	if err = ctx.Err(); err != nil {
		return nil, st.refuse("baseline_unavailable", err)
	}
	if err = st.checkLocation(); err != nil {
		return nil, err
	}
	decision := st.now()
	if scanInstant(decision).reversed(scanInstant(issued)) || !decision.Before(end) || !decision.Before(deadline) {
		return nil, st.refuse("baseline_expired", ErrExpired)
	}
	if !st.sameAuthorityInputs(current) {
		return nil, st.refuse("baseline_rejected", ErrApproval)
	}
	if err = st.recordAt(decision, "baseline_proposed", sha256.Sum256(doc)); err != nil {
		return nil, err
	}
	st.deadline = deadline
	st.proposedAt = decision
	st.pending = doc
	return bytes.Clone(doc), nil
}

// Approve consumes the outstanding challenge even on refusal. Supply freshly
// resolved authority, the exact reviewed document and a detached signature.
// Retain these original bytes privately. Only advance external state after a
// successful journal acknowledgement and an independent durable commit.
func (s Session) Approve(ctx context.Context, root *os.File, document, signature []byte, current Authority) (Head, error) {
	st := s.state
	if st == nil {
		return Head{}, ErrAudit
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := st.checkAudit(); err != nil {
		return Head{}, err
	}
	if st.stopped {
		return Head{}, ErrCaptureChanged
	}
	if st.pending == nil || !bytes.Equal(st.pending, document) {
		return Head{}, st.refuse("baseline_ambiguous", ErrPending)
	}
	if len(signature) != ed25519.SignatureSize {
		return Head{}, st.refuse("baseline_rejected", ErrApproval)
	}
	sig := bytes.Clone(signature)
	statement, next, err := authenticate(st.pending, sig, current, st.head)
	if err != nil {
		return Head{}, st.refuse("baseline_rejected", err)
	}
	from, until, _ := statement.times()
	begin := st.now()
	if scanInstant(begin).reversed(scanInstant(st.proposedAt)) || begin.Before(from) || !begin.Before(until) || !begin.Before(st.deadline) {
		return Head{}, st.refuse("baseline_expired", ErrExpired)
	}
	files, err := st.observe(ctx, root)
	if err != nil {
		return Head{}, err
	}
	if !slices.Equal(files, statement.Files) {
		return Head{}, st.refuse("baseline_changed", ErrChanged)
	}
	if err = ctx.Err(); err != nil {
		return Head{}, st.refuse("baseline_unavailable", err)
	}
	if err = st.checkLocation(); err != nil {
		return Head{}, err
	}
	decision := st.now()
	if scanInstant(decision).reversed(scanInstant(begin)) || decision.Before(from) || !decision.Before(until) || !decision.Before(st.deadline) {
		return Head{}, st.refuse("baseline_expired", ErrExpired)
	}
	if !st.sameAuthorityInputs(current) || !bytes.Equal(document, st.pending) || !bytes.Equal(signature, sig) {
		return Head{}, st.refuse("baseline_rejected", ErrApproval)
	}
	if err = st.recordAt(decision, "baseline_approved", recordDigest(st.pending, sig)); err != nil {
		return Head{}, err
	}
	st.pending = nil
	st.head = next
	st.approvedAt, st.approvalCursor = decision, st.cursor
	return next, nil
}
