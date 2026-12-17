package peerread

import (
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// FeedWindow reauthorizes two distinct rows for offline historical review.
// The caller supplies independently enrolled distribution and approval keys.
// This checks key separation and read scope only. The exclusive deadline
// never extends report freshness or grants permission to change a node.
func (r *Reader) FeedWindow(publisher, consumer Row, scope v5.RateReference, revision uint64, distributionKey, approvalKey [91]byte) (at, until time.Time, err error) {
	return r.reviewWindow(func(batch []Row) bool {
		return publisher.entry.Identity != consumer.entry.Identity &&
			slices.Contains(batch, publisher) && slices.Contains(batch, consumer)
	}, func(t Trust, keys peerKeys) bool {
		if scope != t.Scope || revision != t.Revision || distributionKey == approvalKey ||
			distributionKey == t.CollectorKey || approvalKey == t.CollectorKey {
			return false
		}
		_, distribution := parsePeerKey(distributionKey)
		_, approval := parsePeerKey(approvalKey)
		if distribution == "" || approval == "" {
			return false
		}
		for _, member := range keys.members {
			if usesNodeKey(member, distribution, approval) {
				return false
			}
		}
		return true
	})
}
