package feedreview

import (
	"bytes"
	"slices"
	"testing"
)

func TestFeedDeliveryRequiresStableConsumerBytes(t *testing.T) {
	for _, gap := range []bool{false, true} {
		c := publicationFixture(t, 2)
		var history []SignedManifest
		if gap {
			history = missedPublications(t, c.reviewCase, 2)
		}
		c.collect(t)
		checkpoint, selection := c.ledger.checkpoint, c.grant.Selection
		for _, acquired := range []bool{false, true} {
			review := func(refresh func()) (View, error) {
				if acquired {
					edit := func(*PublicationGrant) { refresh() }
					if gap {
						return c.reviewGap(history, edit)
					}
					return c.review(edit)
				}
				resolve := func() (Grant, error) {
					refresh()
					return c.grant, nil
				}
				if gap {
					return ReadCatchUp(c.reader, c.rows[0], c.rows[1], resolve, history, c.packet)
				}
				return Read(c.reader, c.rows[0], c.rows[1], resolve, c.packet)
			}
			fetched := "unknown"
			if acquired {
				fetched = "acknowledged_change"
			}
			want, err := review(func() {})
			if err != nil || want.Skipped != len(history) || want.Verified != "signature_and_bytes" ||
				want.Fetched != fetched || want.Applied != "unknown" || want.Enforced != "unknown" {
				t.Fatal("missing intact publication", gap, acquired, err)
			}
			// A second refresh could restore the original header. Stop on
			// the first observed change even with a private copy for replay.
			lookups := 0
			got, err := review(func() {
				lookups++
				c.packet.Signature[0] ^= 1
			})
			if lookups != 1 || err != ErrUnavailable || got != (View{}) {
				t.Fatal("missed a changed signature at the first lookup")
			}
			c.packet.Signature[0] ^= 1
			for _, change := range []string{"IPv4 bytes", "IPv6 bytes", "truncated part", "reordered parts", "different buffer", "target", "signature", "link"} {
				if change == "link" && !gap {
					continue
				}
				original := slices.Clone(c.packet.Parts)
				calls := 0
				got, err := review(func() {
					calls++
					if calls != 2 {
						return
					}
					switch change {
					case "IPv4 bytes":
						c.packet.Parts[0][0] ^= 1
					case "IPv6 bytes":
						c.packet.Parts[1][0] ^= 1
					case "truncated part":
						c.packet.Parts[1] = c.packet.Parts[1][:1]
					case "reordered parts":
						slices.Reverse(c.packet.Parts)
					case "different buffer":
						c.packet.Parts[0] = bytes.Clone(c.packet.Parts[0])
						c.packet.Parts[0][0] ^= 1
					case "target":
						c.packet.Manifest[0] ^= 1
					case "signature":
						c.packet.Signature[0] ^= 1
					case "link":
						history[0].Manifest[0] ^= 1
					}
				})
				if calls != 2 || err != ErrUnavailable || got != (View{}) {
					t.Fatal("changed delivery released a partial view", gap, acquired, change, err)
				}
				copy(c.packet.Parts, original)
				switch change {
				case "IPv4 bytes":
					c.packet.Parts[0][0] ^= 1
				case "IPv6 bytes":
					c.packet.Parts[1][0] ^= 1
				case "target":
					c.packet.Manifest[0] ^= 1
				case "signature":
					c.packet.Signature[0] ^= 1
				case "link":
					history[0].Manifest[0] ^= 1
				}
				again, err := review(func() {})
				if err != nil || again != want || c.ledger.checkpoint != checkpoint || c.grant.Selection != selection || c.requests != 2 {
					t.Fatal("local review changed state or repeated an upstream request", gap, acquired, change, err)
				}
			}
		}
	}
}
