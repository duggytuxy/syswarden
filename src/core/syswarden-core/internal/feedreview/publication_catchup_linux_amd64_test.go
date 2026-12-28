package feedreview

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func (c *publicationCase) reviewGap(history []SignedManifest, edit func(*PublicationGrant)) (View, error) {
	return ReadAcquiredCatchUp(c.reader, c.rows[0], c.rows[1], func() (PublicationGrant, error) {
		g := PublicationGrant{Grant: c.grant, Sources: c.sources}
		if edit != nil {
			edit(&g)
		}
		return g, nil
	}, history, c.packet, c.records...)
}

func TestFeedAcquiredCatchUpBindsConsumerAndTarget(t *testing.T) {
	for _, families := range []int{1, 2} {
		c := publicationFixture(t, families)
		other := c.grant.Selection.Consumer
		other.NodeID = "another"
		c.enroll(t, other)
		selection := c.grant.Selection
		history := missedPublications(t, c.reviewCase, MaxSkippedManifests)
		c.collect(t)
		checkpoint := c.ledger.checkpoint
		if got, err := c.review(nil); err != ErrUnavailable || got != (View{}) {
			t.Fatal("direct review skipped historical links")
		}
		want, err := c.catchUp(history)
		if err != nil || want.Skipped != len(history) || want.Fetched != "unknown" {
			t.Fatal("ordinary gap review implied acquisition", err)
		}
		want.Until = time.Unix(c.sources[families-1].Lease.ExpiresAt, 0).UTC()
		want.Fetched = "acknowledged_change"
		calls := 0
		got, err := c.reviewGap(history, func(*PublicationGrant) { calls++ })
		if err != nil || calls != 2 || got != want || got.ProtectedOverlap != "disjoint" ||
			got.Enforced != "unknown" || got.Applied != "unknown" || got.Generation != c.manifest.Generation {
			t.Fatal("acquired review lost the gap, lease or activation boundary", err)
		}
		// A second consumer can review the same final acquisition from a
		// nearer checkpoint only with its own independent approval.
		peer := *c.reviewCase
		peer.rows = slices.Clone(c.rows)
		peer.rows[1] = peer.rows[2]
		s := &peer.grant.Selection
		s.Consumer = other
		s.PreviousGeneration, s.PreviousSHA256 = c.manifest.Generation-1, c.manifest.PreviousSHA256
		s.PreviousObservedAt = c.manifest.ObservedAt - 1
		peer.approve(t)
		near := *c
		near.reviewCase = &peer
		if view, err := near.review(nil); err != nil || view.Generation != got.Generation || view.Skipped != 0 ||
			view.PreviewSHA256 == got.PreviewSHA256 || view.Fetched != got.Fetched {
			t.Fatal("independent direct review did not reuse the final acquisition", err)
		}
		c.grant.Approval = peer.grant.Approval
		if view, err := c.reviewGap(history, nil); err != ErrUnavailable || view != (View{}) {
			t.Fatal("a direct approval crossed the consumer boundary")
		}
		if checkpoint != c.ledger.checkpoint || c.grant.Selection != selection || c.requests != families {
			t.Fatal("consumer review changed a checkpoint or repeated an upstream request")
		}
	}
}

func TestFeedAcquiredCatchUpWithholdsDisputedHistory(t *testing.T) {
	for _, change := range []string{"empty", "over limit", "missing link", "reordered", "old signature", "missing acquisition",
		"reapproved replacement", "local exclusion", "prior approval", "lease expiry", "late lease", "late checkpoint",
		"late historical bytes", "late historical signature", "late target bytes", "late target signature", "late acquisition"} {
		t.Run(change, func(t *testing.T) {
			c := publicationFixture(t, 2)
			c.collect(t)
			switch change {
			case "reapproved replacement":
				c.packet.Parts[0] = c.packet.Parts[0][:strings.IndexByte(string(c.packet.Parts[0]), '\n')+1]
				c.manifest.Parts[0].SHA256 = fingerprint(c.packet.Parts[0])
				c.manifest.Parts[0].Size = len(c.packet.Parts[0])
			case "local exclusion":
				addr := netip.MustParseAddr(strings.Fields(string(c.packet.Parts[0]))[0])
				pinExclusions(t, c.reviewCase, netip.PrefixFrom(addr, 32))
			case "prior approval":
				c.grant.Approval.ApprovedAt = c.manifest.ObservedAt
			case "lease expiry":
				c.now = time.Unix(c.sources[1].Lease.ExpiresAt, 0).UTC()
			}
			history := missedPublications(t, c.reviewCase, 2)
			switch change {
			case "empty":
				history = nil
			case "over limit":
				history = make([]SignedManifest, MaxSkippedManifests+1)
			case "missing link":
				history = history[1:]
			case "reordered":
				slices.Reverse(history)
			case "old signature":
				history[0].Signature[0] ^= 1
			case "missing acquisition":
				c.records = c.records[:1]
			case "reapproved replacement", "prior approval", "lease expiry":
				if _, err := c.catchUp(history); err != nil {
					t.Fatal("control failed ordinary catch-up review", err)
				}
			}
			calls := 0
			got, err := c.reviewGap(history, func(g *PublicationGrant) {
				calls++
				if calls == 2 {
					switch change {
					case "late lease":
						g.Sources[1].Lease.Epoch++
					case "late checkpoint":
						g.Selection.PreviousGeneration++
					case "late historical bytes":
						history[0].Manifest[0] ^= 1
					case "late historical signature":
						history[1].Signature[0] ^= 1
					case "late target bytes":
						c.packet.Manifest[0] ^= 1
					case "late target signature":
						c.packet.Signature[0] ^= 1
					case "late acquisition":
						c.records[0] = c.records[1]
					}
				}
			})
			if err != ErrUnavailable || got != (View{}) || c.requests != 2 ||
				(strings.HasPrefix(change, "late ") && calls != 2) {
				t.Fatal("disputed publication released a view or missed a check", err)
			}
		})
	}
}
