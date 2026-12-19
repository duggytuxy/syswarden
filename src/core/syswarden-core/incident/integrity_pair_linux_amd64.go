//go:build linux && amd64

package incident

import (
	"bytes"
	"reflect"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
)

// IntegrityPoint retains the authorized private inputs to one display.
type IntegrityPoint struct {
	Publication IntegrityPublication `json:"-"`
	Proof       []byte               `json:"-"`
	Trust       capsule.Trust        `json:"-"`
}

// IntegrityPairGrant authorizes correlation in addition to both disclosures.
// The resolver supplies one trusted time for both permits and owns a stable
// read lease on the underlying publication for the entire call.
type IntegrityPairGrant struct {
	AllowComparison bool                  `json:"-"`
	Pages           [2]IntegrityPageGrant `json:"-"`
}

// IntegrityPair contains two historical observations, never a statement about
// the interval between them. The signal counts cover the same whole window.
type IntegrityPair struct {
	Earlier, Later v5.IntegrityReview `json:"-"`
	Until          int64              `json:"-"`
}

func (g IntegrityPairGrant) consistent() bool {
	a, b := g.Pages[0], g.Pages[1]
	x, y := a.Permit.Expected, b.Permit.Expected
	return g.AllowComparison && a.ScopeSHA256 == b.ScopeSHA256 &&
		a.ProofSHA256 != b.ProofSHA256 && x.SelectionSHA256 != y.SelectionSHA256 &&
		x.Identity == y.Identity && x.JournalSHA256 == y.JournalSHA256 &&
		x.BaselineSHA256 == y.BaselineSHA256 && x.EventSHA256 != y.EventSHA256
}

// CompareIntegrityPoints requires both proofs to replay against the same
// signed journal and approved baseline. Sequence order comes from the
// authenticated journal, never from timestamps, proof issue or display order.
func CompareIntegrityPoints(points [2]IntegrityPoint, resolve func() (IntegrityPairGrant, error)) (IntegrityPair, error) {
	if resolve == nil {
		return IntegrityPair{}, ErrIntegrityRead
	}
	var saved [2]IntegrityPoint
	for i, p := range points {
		if len(p.Proof) == 0 || len(p.Proof) > capsule.MaxBytes {
			return IntegrityPair{}, ErrIntegrityRead
		}
		pub, trust, ok := p.Publication.pageSnapshot(p.Trust)
		if !ok {
			return IntegrityPair{}, ErrIntegrityRead
		}
		saved[i] = IntegrityPoint{Publication: pub, Proof: bytes.Clone(p.Proof), Trust: trust}
	}
	var grant IntegrityPairGrant
	var last time.Time
	refresh := func() bool {
		next, err := resolve()
		now := next.Pages[0].Permit.Now.UTC()
		if err != nil || !next.consistent() || !now.Equal(next.Pages[1].Permit.Now.UTC()) ||
			now.Before(last) || !reflect.DeepEqual(points, saved) {
			return false
		}
		if !last.IsZero() {
			for i := range grant.Pages {
				grant.Pages[i].Permit.Now = next.Pages[i].Permit.Now
			}
			if grant != next {
				return false
			}
		}
		grant, last = next, now
		return true
	}
	var pages [2]v5.IntegrityPage
	for i, p := range saved {
		result, err := p.Publication.Page(p.Proof, func() (IntegrityPageGrant, error) {
			if !refresh() {
				return IntegrityPageGrant{}, ErrIntegrityRead
			}
			return grant.Pages[i], nil
		}, p.Trust)
		if err != nil {
			return IntegrityPair{}, ErrIntegrityRead
		}
		pages[i], err = v5.DecodeIntegrityPage(result.Frame)
		if err != nil {
			return IntegrityPair{}, ErrIntegrityRead
		}
	}
	a, b := pages[0].Review, pages[1].Review
	until := min(pages[0].Until, pages[1].Until)
	if !refresh() || last.Unix() >= until || a.IncidentSHA256 != b.IncidentSHA256 ||
		a.Sequence >= b.Sequence || a.Files != b.Files || a.Stale != b.Stale || a.Overflow != b.Overflow ||
		a.Invalidated != b.Invalidated || a.ScanOnly != b.ScanOnly || a.Incomplete != b.Incomplete {
		return IntegrityPair{}, ErrIntegrityRead
	}
	return IntegrityPair{Earlier: a, Later: b, Until: until}, nil
}
