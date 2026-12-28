package feedreview

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type publicationCase struct {
	*reviewCase
	ledger   *testLedger
	sources  [2]PublicationSource
	records  []AcquiredPart
	requests int
}

func publicationFixture(t *testing.T, families int) *publicationCase {
	t.Helper()
	ledger, owner := leaseFixture()
	c := &publicationCase{reviewCase: newReview(t), ledger: ledger}
	s := &c.grant.Selection
	if families == 1 {
		s.IPv6 = false
		c.manifest.Parts = c.manifest.Parts[:1]
		c.packet.Parts = c.packet.Parts[:1]
	}
	pinExclusions(t, c.reviewCase, netip.MustParsePrefix("192.0.2.0/24"))
	c.publish(t)
	c.approve(t)
	for i, part := range c.manifest.Parts {
		owner.Source.SourceSHA256 = s.SourceSHA256
		owner.Source.RepresentationSHA256 = reviewRef(part.Family).SHA256
		owner.ExpiresAt = c.now.Unix() + 40 - int64(i)
		c.sources[i] = PublicationSource{Lease: owner, Publisher: s.Publisher, Scope: s.Scope, ConfigSHA256: s.ConfigSHA256,
			ProvenanceSHA256: s.ProvenanceSHA256, Family: part.Family}
	}
	return c
}

func (c *publicationCase) acquire(t *testing.T, index int, status string) (string, AcquiredPart, error) {
	t.Helper()
	s := c.sources[index]
	limit := "257"
	if s.Family == "ipv6" {
		limit = "18446744073709551617"
	}
	p := NetworkAcquisitionPolicy{Source: s.Lease.Source, Family: s.Family, Entries: FeedEntryRange{2, 2}, MaxAddresses: limit, MaxEntryChanges: 2}
	body := string(c.packet.Parts[index])
	fetch := func(ctx context.Context, source FeedSource, conditions Conditions) (FetchResponse, VerifiedFeed) {
		c.requests++
		if status == "304 Not Modified" {
			if conditions.IfNoneMatch != "\"version\"" {
				t.Fatal("conditional request lost its validator")
			}
			body = ""
		}
		raw := "HTTP/1.1 " + status + "\r\nETag: \"version\"\r\n\r\n" + body
		response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
		if err != nil {
			t.Fatal(err)
		}
		proof := VerifiedFeed{Source: source, SHA256: c.manifest.Parts[index].SHA256, ObservedAt: c.manifest.ObservedAt, ExpiresAt: c.manifest.ExpiresAt}
		return ReadAcquisitionResponse(ctx, source, response), proof
	}
	return p.AcquireForReview(t.Context(), c.ledger, s, func() int64 { return c.manifest.ObservedAt + 2 }, fetch)
}

func (c *publicationCase) collect(t *testing.T) {
	t.Helper()
	for i := range c.manifest.Parts {
		outcome, record, err := c.acquire(t, i, "200 OK")
		if err != nil || outcome != "changed" || record == (AcquiredPart{}) {
			t.Fatal("missing acknowledged network acquisition", outcome, err)
		}
		c.records = append(c.records, record)
	}
}

func (c *publicationCase) review(edit func(*PublicationGrant)) (View, error) {
	return ReadAcquired(c.reader, c.rows[0], c.rows[1], func() (PublicationGrant, error) {
		g := PublicationGrant{Grant: c.grant, Sources: c.sources}
		if edit != nil {
			edit(&g)
		}
		return g, nil
	}, c.packet, c.records...)
}

func TestFeedAcquireSignedConsumerReview(t *testing.T) {
	for _, families := range []int{1, 2} {
		c := publicationFixture(t, families)
		c.collect(t)
		checkpoint := c.ledger.checkpoint
		ordinary, err := c.read()
		if err != nil || ordinary.Fetched != "unknown" {
			t.Fatal("ordinary packet review claimed acquisition", err)
		}
		calls := 0
		got, err := c.review(func(*PublicationGrant) { calls++ })
		ordinary.Fetched = "acknowledged_change"
		ordinary.Until = time.Unix(c.sources[families-1].Lease.ExpiresAt, 0).UTC()
		if err != nil || calls != 2 || got != ordinary || got.Enforced != "unknown" || got.Applied != "unknown" ||
			got.ProtectedOverlap != "disjoint" || c.requests != families || checkpoint != c.ledger.checkpoint {
			t.Fatal("review changed the ledger, missed a check or inferred activation", err)
		}
		// Check the entire acquisition batch, including any pointer-based JSON methods.
		wantBatch := "[" + strings.TrimSuffix(strings.Repeat("{},", families), ",") + "]"
		if data, err := json.Marshal(c.records); err != nil || string(data) != wantBatch {
			t.Fatal("local receipt became an export")
		}
		for status, want := range map[string]string{"200 OK": "unchanged", "304 Not Modified": "reused"} {
			outcome, record, err := c.acquire(t, 0, status)
			if err != nil || outcome != want || record != (AcquiredPart{}) {
				t.Fatal("unchanged data produced a fresh comparison record", outcome, err)
			}
		}
		if c.requests != families+2 {
			t.Fatal("unexpected request count")
		}
	}

	for _, change := range []string{"missing", "reordered", "configuration", "provenance", "observation", "expiry",
		"replacement", "changed bytes", "signature", "local exclusion", "prior approval", "lease expiry",
		"revoked epoch", "other representation", "other credentials", "unknown publisher", "lost acknowledgement"} {
		t.Run(change, func(t *testing.T) {
			c := publicationFixture(t, 2)
			if change == "lost acknowledgement" {
				c.ledger.failRead = 3
				outcome, record, err := c.acquire(t, 0, "200 OK")
				if err != ErrUnavailable || outcome != "" || record != (AcquiredPart{}) || c.requests != 1 ||
					c.ledger.caches[c.sources[0].Lease.Source].Proof.SHA256 != c.manifest.Parts[0].SHA256 {
					t.Fatal("unacknowledged write produced publication evidence")
				}
				return
			}
			c.collect(t)
			other := reviewRef("replacement").SHA256
			switch change {
			case "missing":
				c.records = c.records[:1]
			case "reordered":
				c.records[0], c.records[1] = c.records[1], c.records[0]
			case "configuration":
				c.manifest.ConfigSHA256, c.grant.Selection.ConfigSHA256 = other, other
			case "provenance":
				c.manifest.ProvenanceSHA256, c.grant.Selection.ProvenanceSHA256 = other, other
			case "observation":
				c.manifest.ObservedAt++
			case "expiry":
				c.manifest.ExpiresAt++
			case "replacement":
				c.packet.Parts[0] = c.packet.Parts[0][:strings.IndexByte(string(c.packet.Parts[0]), '\n')+1]
				c.manifest.Parts[0].SHA256 = fingerprint(c.packet.Parts[0])
				c.manifest.Parts[0].Size = len(c.packet.Parts[0])
			case "local exclusion":
				address := netip.MustParseAddr(strings.Fields(string(c.packet.Parts[0]))[0])
				pinExclusions(t, c.reviewCase, netip.PrefixFrom(address, 32))
			case "prior approval":
				c.grant.Approval.ApprovedAt = c.manifest.ObservedAt
			case "lease expiry":
				c.now = time.Unix(c.sources[1].Lease.ExpiresAt, 0).UTC()
			}
			c.publish(t)
			c.approve(t)
			switch change {
			case "signature":
				c.packet.Signature[0] ^= 1
			case "changed bytes":
				c.packet.Parts[1][0] ^= 1
			case "configuration", "provenance", "observation", "expiry", "replacement", "prior approval":
				if _, err := c.read(); err != nil {
					t.Fatal("expected a signed standalone packet for comparison", err)
				}
			}
			calls := 0
			got, err := c.review(func(g *PublicationGrant) {
				calls++
				if calls == 2 {
					lease := &g.Sources[1].Lease
					switch change {
					case "revoked epoch":
						lease.Epoch++
					case "other representation":
						lease.Source.RepresentationSHA256 = other
					case "other credentials":
						lease.Source.Scope.CredentialScopeSHA256 = other
					case "unknown publisher":
						lease.PublisherSHA256 = other
					}
				}
			})
			if err != ErrUnavailable || got != (View{}) || c.requests != 2 {
				t.Fatal("unbound publication released a view or started transport", err)
			}
			switch change {
			case "revoked epoch", "other representation", "other credentials", "unknown publisher":
				if calls != 2 {
					t.Fatal("missed final authority check")
				}
			}
		})
	}
}
