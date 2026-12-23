package incident

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"reflect"
	"slices"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
	"syswarden-core/journal"
)

// IntegrityPageGrant authorizes DisplayPrivate for one audience and exact
// signed proof. Resolve both pins independently of the submitted bytes.
// ValidUntil is the audience's exclusive deadline in Unix seconds.
type IntegrityPageGrant struct {
	Permit      IntegrityPermit `json:"-"`
	ScopeSHA256 string          `json:"-"`
	ProofSHA256 string          `json:"-"`
	ValidUntil  int64           `json:"-"`
}

// IntegrityPageResolver must check the current audience, enrollment, keys,
// evidence permissions and revocation on every call. Revoke the revision
// when any of these bindings changes, including across restarts.
type IntegrityPageResolver func() (IntegrityPageGrant, error)

// IntegrityPageResult stays private. Deliver the digest independently over
// a trusted channel and reauthorize every display, including retries.
type IntegrityPageResult struct {
	Frame  []byte            `json:"-"`
	Digest [sha256.Size]byte `json:"-"`
}

// Bound each mutable input before taking a private copy. Under the caller's
// private lease, capture journal metadata without opening either file. Check
// it again after every resolver, including those after the locked replay.
func (p IntegrityPublication) pageSnapshot(t capsule.Trust) (IntegrityPublication, capsule.Trust, func() bool) {
	e := &p.Evidence
	a := &e.Approval
	in := p.Plan.input()
	in.Claims, in.Records = e.Claims, e.Records
	if !p.separateKeys(t) || in.checkLimits() != nil || len(e.Files) > integrity.MaxFiles ||
		len(a.Authority.Scope.Paths) > integrity.MaxFiles || len(a.Document) > integrity.MaxBaselineBytes ||
		len(a.Signature) != ed25519.SignatureSize || len(t.Signature) != ed25519.SignatureSize {
		return IntegrityPublication{}, capsule.Trust{}, nil
	}
	if w := e.Package; w != nil {
		if len(w.Document) > integrity.MaxPackageStatementBytes || len(w.Signature) != ed25519.SignatureSize {
			return IntegrityPublication{}, capsule.Trust{}, nil
		}
		witness := *w
		witness.Document, witness.Signature = bytes.Clone(w.Document), bytes.Clone(w.Signature)
		witness.Authority.PublicKey = bytes.Clone(w.Authority.PublicKey)
		e.Package = &witness
	}
	t.Root, t.Snapshot.Signer, t.Signature = bytes.Clone(t.Root), bytes.Clone(t.Snapshot.Signer), bytes.Clone(t.Signature)
	p.Plan.Trust.Source.Authority.PublicKey = bytes.Clone(p.Plan.Trust.Source.Authority.PublicKey)
	p.Plan.Expected, p.Plan.RequiredNativeSources = slices.Clone(p.Plan.Expected), slices.Clone(p.Plan.RequiredNativeSources)
	a.Document, a.Signature = bytes.Clone(a.Document), bytes.Clone(a.Signature)
	a.Authority.PublicKey, a.Authority.Scope.Paths = bytes.Clone(a.Authority.PublicKey), slices.Clone(a.Authority.Scope.Paths)
	e.Files, e.Claims, e.Records = slices.Clone(e.Files), slices.Clone(e.Claims), slices.Clone(e.Records)
	for i := range e.Claims {
		e.Claims[i] = bytes.Clone(e.Claims[i])
	}
	for i := range e.Records {
		e.Records[i].Data = bytes.Clone(e.Records[i].Data)
	}
	dir, name := p.Directory, p.Name
	id, err := journal.ObservePublication(dir, name)
	if err != nil {
		return IntegrityPublication{}, capsule.Trust{}, nil
	}
	return p, t, func() bool { return id.Matches(dir, name) }
}

// Page verifies a fresh display grant and the signed proof before reading
// the journal. Only the exact approved historical review can be disclosed.
func (p IntegrityPublication) Page(data []byte, resolve IntegrityPageResolver, t capsule.Trust) (IntegrityPageResult, error) {
	return p.page(data, resolve, t, nil)
}

func (p IntegrityPublication) page(data []byte, resolve IntegrityPageResolver, t capsule.Trust, replay *integrityReplay) (IntegrityPageResult, error) {
	if resolve == nil || len(data) == 0 || len(data) > capsule.MaxBytes {
		return IntegrityPageResult{}, ErrIntegrityRead
	}
	source, trust, sameJournal := p.pageSnapshot(t)
	if sameJournal == nil {
		return IntegrityPageResult{}, ErrIntegrityRead
	}
	proof := bytes.Clone(data)
	pin := proofSHA256(proof)
	var grant IntegrityPageGrant
	current := func() (IntegrityPermit, error) {
		next, err := resolve()
		if err != nil || !validDigest(next.ScopeSHA256) || next.ProofSHA256 != pin ||
			next.Permit.Now.Unix() >= next.ValidUntil || next.ValidUntil > 253402300799 ||
			!bytes.Equal(data, proof) || !reflect.DeepEqual(source, p) || !reflect.DeepEqual(trust, t) || !sameJournal() {
			return IntegrityPermit{}, ErrIntegrityRead
		}
		// IntegrityPermit.refresh compares the entire permit except for the
		// advancing clock. The audience and its deadline must also stay fixed.
		if grant.ScopeSHA256 != "" && (next.ScopeSHA256 != grant.ScopeSHA256 || next.ValidUntil != grant.ValidUntil) {
			return IntegrityPermit{}, ErrIntegrityRead
		}
		grant = next
		return next.Permit, nil
	}
	_, projection, err := source.verify(proof, current, trust, DisplayPrivate)
	if err != nil {
		return IntegrityPageResult{}, ErrIntegrityRead
	}
	at, expected := grant.Permit.Now.Unix(), grant.Permit.Expected
	until := min(at+v5.MaxIntegrityPageSeconds, grant.ValidUntil, expected.ValidUntil, trust.Snapshot.NotAfter, trust.Snapshot.FreshUntil)
	frame, err := v5.EncodeIntegrityPage(v5.IntegrityPage{
		Schema: v5.IntegrityPageSchema, Scope: grant.ScopeSHA256, Selection: expected.SelectionSHA256,
		Revision: expected.Revision, At: at, Until: until, Review: projection.review.IntegrityReview,
	})
	if err != nil {
		return IntegrityPageResult{}, ErrIntegrityRead
	}
	digest := sha256.Sum256(frame)
	final, err := grant.Permit.refresh(current, trust)
	if err != nil || final.Now.Unix() >= until {
		return IntegrityPageResult{}, ErrIntegrityRead
	}
	if replay != nil {
		*replay = *projection.review
	}
	return IntegrityPageResult{Frame: frame, Digest: digest}, nil
}
