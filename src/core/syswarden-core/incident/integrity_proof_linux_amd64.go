package incident

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"os"
	"reflect"
	"slices"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
)

// IntegrityPublication borrows private inputs for one selected comparison.
// Keep the directory open and the inputs immutable during a call. Recover the
// plan, authorities and original evidence independently of any capsule.
type IntegrityPublication struct {
	Directory *os.File          `json:"-"`
	Name      string            `json:"-"`
	Plan      IntegrityPlan     `json:"-"`
	Evidence  IntegrityEvidence `json:"-"`
}

type IntegrityOperation string

const (
	SignRedacted          IntegrityOperation = "sign_redacted"
	VerifyPrivate         IntegrityOperation = "verify_private"
	DisplayPrivate        IntegrityOperation = "display_private"
	ProvisionVerifier     IntegrityOperation = "provision_verifier"
	ProvisionScanVerifier IntegrityOperation = "provision_scan_verifier"
)

// IntegrityPermit is supplied by the current local authority. Each revision
// belongs to one disclosure, audience and set of pins. On any change revoke
// the previous revision. A frame digest alone never confers read permission.
type IntegrityPermit struct {
	Operation                  IntegrityOperation
	Now                        time.Time
	Expected                   capsule.IntegrityCommitment
	RootSHA256, SnapshotSHA256 string
}

// IntegrityResult stays private. Pass Frame and its verified SHA-256 to a
// text or terminal adapter only while the same disclosure remains authorized.
type IntegrityResult struct {
	Report capsule.IntegrityReport
	Frame  []byte            `json:"-"`
	Digest [sha256.Size]byte `json:"-"`
}

func proofSHA256(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// After replay has validated identities, kinds and bounds, commit the
// supplied records as a multiset. Order cannot affect the result. Swapping
// equally rated claims or adding a duplicate changes the evidence commitment
// even when all nine displayed lines stay the same.
func (e IntegrityEvidence) inputsDigest() string {
	items := make([]string, 0, len(e.Claims)+len(e.Records)+1)
	for _, claim := range e.Claims {
		items = append(items, reviewDigest("claim", proofSHA256(claim)))
	}
	for _, r := range e.Records {
		items = append(items, reviewDigest("record", r.Schema, proofSHA256(r.Data)))
	}
	if p := e.Package; p != nil {
		items = append(items, reviewDigest("witness", proofSHA256(p.Document), proofSHA256(p.Signature), p.TransactionSHA256, proofSHA256(p.Authority.PublicKey)))
	}
	slices.Sort(items)
	return reviewDigest("inputs", items...)
}

// Prepare rebuilds the exact proposed commitment from protected history for
// independent approval. ValidUntil rounds down to whole Unix seconds. This
// method does not authorize either signing or disclosure.
func (p IntegrityPublication) Prepare(access IntegrityAccess, revision uint64, from int64) (capsule.IntegrityCommitment, error) {
	expected, _, err := p.rebuild(access, revision, from)
	return expected, err
}

// Keep the checked counts and their v1 commitment together. A private page
// must never parse display lines or reopen the journal for a second review.
type integrityProjection struct {
	review *integrityReplay
	frame  []byte
}

func (p IntegrityPublication) rebuild(access IntegrityAccess, revision uint64, from int64) (capsule.IntegrityCommitment, *integrityProjection, error) {
	var zero capsule.IntegrityCommitment
	if p.Directory == nil || access.Now.Unix() < from || access.Now.Unix() >= access.ValidUntil.Unix() {
		return zero, nil, ErrIntegrityRead
	}
	review, receipt, err := readIntegrityPublication(p.Directory, p.Name, access, p.Plan, p.Evidence)
	if err != nil || (p.Evidence.Package != nil && review.Manager == "unknown") {
		// A supplied witness must verify before it can enter a signed projection.
		// An absent witness leaves package association unknown.
		return zero, nil, ErrIntegrityRead
	}
	frame, err := v5.EncodeIntegrityReview(review.IntegrityReview)
	if err != nil {
		return zero, nil, ErrIntegrityRead
	}
	e := capsule.IntegrityCommitment{
		Identity:        p.Plan.Trust.Source.Anchor.Cursor.Identity,
		SelectionSHA256: review.SelectionSHA256, JournalSHA256: receipt,
		EventSHA256: p.Plan.Event.SHA256, BaselineSHA256: p.Plan.BaselineSHA256,
		FrameSHA256: proofSHA256(frame), InputsSHA256: p.Evidence.inputsDigest(),
		Revision: revision, ValidFrom: from, ValidUntil: access.ValidUntil.Unix(),
	}
	if e.Validate() != nil {
		return zero, nil, ErrIntegrityRead
	}
	return e, &integrityProjection{review: review, frame: frame}, nil
}

// The journal signer, operator, optional package witness, evidence root and
// evidence signer must all be independent. Provenance and separation from
// release credentials still require independent enrollment.
func (p IntegrityPublication) separateKeys(t capsule.Trust) bool {
	return make(integrityKeyRoles).accept(p, t)
}

// Within a joint review, rotation within a role is permitted. A key used
// in another publication or proof must never change its role.
type integrityKeyRoles map[string]string

func (roles integrityKeyRoles) accept(p IntegrityPublication, t capsule.Trust) bool {
	allow := func(role string, key ed25519.PublicKey) bool {
		if len(key) != ed25519.PublicKeySize {
			return false
		}
		if previous, ok := roles[string(key)]; ok {
			return previous == role
		}
		roles[string(key)] = role
		return true
	}
	witness := p.Evidence.Package
	return allow("journal", p.Plan.Trust.Source.Authority.PublicKey) &&
		allow("operator", p.Evidence.Approval.Authority.PublicKey) &&
		allow("evidence root", t.Root) && allow("evidence signer", t.Snapshot.Signer) &&
		(witness == nil || allow("package", witness.Authority.PublicKey))
}

// IntegrityResolver must apply current membership, revocation, key and
// disclosure policies on each call. The resolver is independent of the proof.
type IntegrityResolver func() (IntegrityPermit, error)

func (g IntegrityPermit) current(t capsule.Trust, op IntegrityOperation) bool {
	e, at := g.Expected, g.Now.Unix()
	return g.Operation == op && e.Validate() == nil && at >= e.ValidFrom && at < e.ValidUntil &&
		at >= t.Snapshot.NotBefore && at < t.Snapshot.NotAfter && at >= t.Snapshot.AsOf && at < t.Snapshot.FreshUntil &&
		g.RootSHA256 == proofSHA256(t.Root) && validDigest(g.SnapshotSHA256) && g.SnapshotSHA256 == t.SnapshotSHA256
}

func (g IntegrityPermit) refresh(resolve IntegrityResolver, t capsule.Trust) (IntegrityPermit, error) {
	next, err := resolve()
	if err != nil || next.Now.UTC().Before(g.Now.UTC()) || !next.current(t, g.Operation) {
		return IntegrityPermit{}, ErrIntegrityRead
	}
	g.Now = next.Now
	if next != g {
		return IntegrityPermit{}, ErrIntegrityRead
	}
	return next, nil
}

func (p IntegrityPublication) authorize(resolve IntegrityResolver, t capsule.Trust, op IntegrityOperation) (IntegrityPermit, error) {
	if resolve == nil || !p.separateKeys(t) {
		return IntegrityPermit{}, ErrIntegrityRead
	}
	grant, err := resolve()
	if err != nil || !grant.current(t, op) {
		return IntegrityPermit{}, ErrIntegrityRead
	}
	return grant, nil
}

// Reauthorize after replay, before using an evidence key or returning data.
func (p IntegrityPublication) replay(grant IntegrityPermit, resolve IntegrityResolver, t capsule.Trust) (IntegrityPermit, *integrityProjection, error) {
	e := grant.Expected
	a := IntegrityAccess{Authorized: true, SelectionSHA256: e.SelectionSHA256, Now: grant.Now, ValidUntil: time.Unix(e.ValidUntil, 0).UTC()}
	actual, projection, err := p.rebuild(a, e.Revision, e.ValidFrom)
	if err != nil || actual != e {
		return IntegrityPermit{}, nil, ErrIntegrityRead
	}
	grant, err = grant.refresh(resolve, t)
	if err != nil {
		return IntegrityPermit{}, nil, ErrIntegrityRead
	}
	return grant, projection, nil
}

// A resolver can reuse borrowed storage, including buffers unrelated to
// its return value. Check the original inputs at every authorization boundary
// so a later callback cannot restore a substitution and conceal the change.
func (p IntegrityPublication) protectedResolver(resolve IntegrityResolver, t capsule.Trust, original, saved []byte) (IntegrityPublication, capsule.Trust, IntegrityResolver) {
	if resolve == nil {
		return IntegrityPublication{}, capsule.Trust{}, nil
	}
	source, trust, sameJournal := p.pageSnapshot(t)
	if sameJournal == nil {
		return IntegrityPublication{}, capsule.Trust{}, nil
	}
	current := func() (IntegrityPermit, error) {
		grant, err := resolve()
		if err != nil || subtle.ConstantTimeCompare(original, saved) != 1 || !reflect.DeepEqual(source, p) ||
			!reflect.DeepEqual(trust, t) || !sameJournal() {
			return IntegrityPermit{}, ErrIntegrityRead
		}
		return grant, nil
	}
	return source, trust, current
}

// VerifierInput is for the independent evidence authority. Reconstruct
// the approved commitment from protected history before disclosing the
// offline verifier's private JSON. Keep it separate from the proof sender.
func (p IntegrityPublication) VerifierInput(resolve IntegrityResolver, t capsule.Trust) ([]byte, error) {
	return p.verifierInput(resolve, t, nil)
}

// VerifierInputForScans requires ProvisionScanVerifier for this recipient
// and all private scan groups. Leave Evidence.Files nil. No scan rows or
// claims about the completeness of observation enter the verifier input.
func (p IntegrityPublication) VerifierInputForScans(resolve IntegrityResolver, t capsule.Trust, h integrity.ScanHistory) ([]byte, error) {
	return p.verifierInput(resolve, t, &h)
}

func (p IntegrityPublication) verifierInput(resolve IntegrityResolver, t capsule.Trust, h *integrity.ScanHistory) ([]byte, error) {
	op := ProvisionVerifier
	var cursor v5.JournalCursor
	if h != nil {
		var err error
		p, cursor, err = p.selectScan(*h)
		if err != nil {
			return nil, ErrIntegrityRead
		}
		op = ProvisionScanVerifier
	}
	p, t, resolve = p.protectedResolver(resolve, t, nil, nil)
	grant, err := p.authorize(resolve, t, op)
	if err != nil {
		return nil, ErrIntegrityRead
	}
	// Check the independent trust signature before opening the journal.
	data, err := capsule.EncodeIntegrityVerifierInput(grant.Expected, t, grant.Now.Unix())
	if err != nil {
		return nil, ErrIntegrityRead
	}
	grant, projection, err := p.replay(grant, resolve, t)
	if err == nil && h != nil {
		if _, err = p.auditHistory(*h, cursor, projection.review); err == nil {
			_, err = grant.refresh(resolve, t)
		}
	}
	if err != nil {
		clear(data)
		return nil, ErrIntegrityRead
	}
	return data, nil
}

// Sign returns the redacted capsule. The resolver must check current
// enrollment and authorization for SignRedacted on every call.
func (p IntegrityPublication) Sign(resolve IntegrityResolver, t capsule.Trust, signer ed25519.PrivateKey) ([]byte, error) {
	if len(signer) != ed25519.PrivateKeySize {
		return nil, ErrIntegrityRead
	}
	key := ed25519.PrivateKey(bytes.Clone(signer))
	defer clear(key)
	p, t, resolve = p.protectedResolver(resolve, t, signer, key)
	grant, err := p.authorize(resolve, t, SignRedacted)
	if err != nil {
		return nil, ErrIntegrityRead
	}
	grant, _, err = p.replay(grant, resolve, t)
	if err != nil {
		return nil, ErrIntegrityRead
	}
	data, err := capsule.SignIntegrity(grant.Expected, t, grant.Now.Unix(), key)
	if err != nil {
		return nil, ErrIntegrityRead
	}
	if _, err = grant.refresh(resolve, t); err != nil {
		return nil, ErrIntegrityRead
	}
	return data, nil
}

// Verify returns the independently reconstructed frame only for VerifyPrivate.
// A verifier without read authorization can use capsule.VerifyIntegrity with
// independent commitments and never receives the frame.
func (p IntegrityPublication) Verify(data []byte, resolve IntegrityResolver, t capsule.Trust) (IntegrityResult, error) {
	if len(data) == 0 || len(data) > capsule.MaxBytes {
		return IntegrityResult{}, ErrIntegrityRead
	}
	proof := bytes.Clone(data)
	p, t, resolve = p.protectedResolver(resolve, t, data, proof)
	report, projection, err := p.verify(proof, resolve, t, VerifyPrivate)
	if err != nil {
		return IntegrityResult{}, ErrIntegrityRead
	}
	return IntegrityResult{Report: report, Frame: projection.frame, Digest: sha256.Sum256(projection.frame)}, nil
}

func (p IntegrityPublication) verify(data []byte, resolve IntegrityResolver, t capsule.Trust, op IntegrityOperation) (capsule.IntegrityReport, *integrityProjection, error) {
	if len(data) == 0 || len(data) > capsule.MaxBytes {
		return capsule.IntegrityReport{}, nil, ErrIntegrityRead
	}
	grant, err := p.authorize(resolve, t, op)
	if err != nil {
		return capsule.IntegrityReport{}, nil, ErrIntegrityRead
	}
	// Reject a damaged or unrelated capsule before opening a private journal.
	report, err := capsule.VerifyIntegrity(data, grant.Expected, t, grant.Now.Unix())
	if err != nil {
		return capsule.IntegrityReport{}, nil, ErrIntegrityRead
	}
	grant, err = grant.refresh(resolve, t)
	if err != nil {
		return capsule.IntegrityReport{}, nil, ErrIntegrityRead
	}
	_, projection, err := p.replay(grant, resolve, t)
	if err != nil {
		return capsule.IntegrityReport{}, nil, ErrIntegrityRead
	}
	return report, projection, nil
}
