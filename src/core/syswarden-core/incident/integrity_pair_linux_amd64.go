//go:build linux && amd64

package incident

import (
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

// CompareIntegrityPoints requires both proofs to replay against the same
// signed journal and approved baseline. Sequence order comes from the
// authenticated journal, never from timestamps, proof issue or display order.
func CompareIntegrityPoints(points [2]IntegrityPoint, resolve func() (IntegrityPairGrant, error)) (IntegrityPair, error) {
	if resolve == nil {
		return IntegrityPair{}, ErrIntegrityRead
	}
	history, err := compareIntegrity(points[:], func() (IntegrityHistoryGrant, error) {
		grant, err := resolve()
		return IntegrityHistoryGrant{AllowHistory: grant.AllowComparison, Pages: grant.Pages[:]}, err
	}, false)
	if err != nil {
		return IntegrityPair{}, ErrIntegrityRead
	}
	return IntegrityPair{Earlier: history.Reviews[0], Later: history.Reviews[1], Until: history.Until}, nil
}
