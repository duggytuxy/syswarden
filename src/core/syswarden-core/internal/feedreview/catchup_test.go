package feedreview

import (
	"errors"
	"slices"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func missedPublications(t *testing.T, c *reviewCase, count int) []SignedManifest {
	t.Helper()
	history := make([]SignedManifest, count)
	for i := range history {
		m := c.manifest
		m.ObservedAt = c.manifest.ObservedAt - int64(count-i)
		m.ExpiresAt = m.ObservedAt + 1
		wire, err := v5.EncodeFeedSnapshot(m)
		if err != nil {
			t.Fatal(err)
		}
		history[i] = SignedManifest{wire, reviewSign(t, c.distributor, ManifestDigest(wire))}
		c.manifest.PreviousSHA256 = fingerprint(wire)
		c.manifest.Generation++
	}
	c.publish(t)
	preview, err := CatchUpPreviewSHA256(c.grant.Selection, history, c.packet.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	a := &c.grant.Approval
	a.PreviewSHA256 = preview
	digest, err := ApprovalDigest(*a)
	if err != nil {
		t.Fatal(err)
	}
	a.Signature = reviewSign(t, c.approver, digest)
	return history
}

func (c *reviewCase) catchUp(history []SignedManifest) (View, error) {
	return ReadCatchUp(c.reader, c.rows[0], c.rows[1], func() (Grant, error) { return c.grant, nil }, history, c.packet)
}

func TestFeedCatchUpIsolatedConsumers(t *testing.T) {
	c := newReview(t)
	other := c.grant.Selection.Consumer
	other.NodeID = "another"
	c.enroll(t, other)
	original := c.grant.Selection
	history := missedPublications(t, c, MaxSkippedManifests)
	reject(t, c) // Ordinary review must still refuse a gap.
	view, err := c.catchUp(history)
	if err != nil || view.Generation != c.manifest.Generation || view.Skipped != len(history) ||
		view.Verified != "signature_and_bytes" || view.Applied != "unknown" || view.Fetched != "unknown" || view.Enforced != "unknown" ||
		view.PreviewSHA256 != c.grant.Approval.PreviewSHA256 || c.grant.Selection != original {
		t.Fatal("missed history changed local authority or implied live telemetry", err)
	}

	// A second consumer in the very same registry has the penultimate
	// checkpoint. Its ordinary approval cannot be borrowed by the first.
	peer := *c
	peer.rows = slices.Clone(c.rows)
	peer.rows[1] = peer.rows[2]
	peer.grant.Selection.Consumer = other
	if got, err := peer.catchUp(history); err == nil || got != (View{}) {
		t.Fatal("approval crossed a consumer boundary")
	}
	s := &peer.grant.Selection
	s.PreviousGeneration, s.PreviousSHA256 = peer.manifest.Generation-1, peer.manifest.PreviousSHA256
	s.PreviousObservedAt = peer.manifest.ObservedAt - 1
	peer.approve(t)
	c.grant.Approval = peer.grant.Approval
	if got, err := c.catchUp(history); err == nil || got != (View{}) {
		t.Fatal("latest consumer approved the disconnected consumer's gap")
	}
	if got, err := peer.read(); err != nil || got.Generation != view.Generation || got.Skipped != 0 || got.PreviewSHA256 == view.PreviewSHA256 {
		t.Fatal("failure on one consumer blocked its neighbor", err)
	}
}

func TestFeedCatchUpRejectsBrokenHistory(t *testing.T) {
	for _, fault := range []string{"missing", "excessive", "gap", "replay", "reordered", "signature", "noncanonical",
		"wrong key", "fork", "earlier epoch", "different source", "changed provenance", "missing family", "replayed observation",
		"bootstrap", "target payload", "target expired", "revoked", "old rows"} {
		t.Run(fault, func(t *testing.T) {
			c := newReview(t)
			history := missedPublications(t, c, 2)
			m, err := v5.DecodeFeedSnapshot(history[0].Manifest)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "missing":
				history = nil
			case "excessive":
				history = make([]SignedManifest, MaxSkippedManifests+1)
			case "gap":
				history = history[1:]
			case "replay":
				history[1] = history[0]
			case "reordered":
				slices.Reverse(history)
			case "signature":
				history[0].Signature[0] ^= 1
			case "noncanonical":
				history[0].Manifest = append(history[0].Manifest, ' ')
			case "wrong key":
				history[0].Signature = reviewSign(t, c.approver, ManifestDigest(history[0].Manifest))
			case "bootstrap":
				c.grant.Selection.PreviousGeneration = 0
			case "target payload":
				c.packet.Parts[1][0] ^= 1
			case "target expired":
				c.manifest.ExpiresAt = c.now.Unix()
				c.publish(t)
			case "revoked":
				c.grant.Viewer = Actor{}
			case "old rows":
				if _, err := c.reader.Refresh(t.Context()); err != nil {
					t.Fatal(err)
				}
			default:
				switch fault {
				case "fork":
					m.PreviousSHA256 = reviewRef("fork").SHA256
				case "earlier epoch":
					m.Epoch--
				case "different source":
					m.SourceSHA256 = reviewRef("other").SHA256
				case "changed provenance":
					m.ProvenanceSHA256 = reviewRef("other").SHA256
				case "missing family":
					m.Parts = m.Parts[:1]
				case "replayed observation":
					m.ObservedAt = c.grant.Selection.PreviousObservedAt
				}
				// Re-sign every subsequent manifest so that only the altered
				// link violates the local policy. No digest gap remains.
				for i := range history {
					if i != 0 {
						m, err = v5.DecodeFeedSnapshot(history[i].Manifest)
						if err != nil {
							t.Fatal(err)
						}
						m.PreviousSHA256 = fingerprint(history[i-1].Manifest)
					}
					wire, err := v5.EncodeFeedSnapshot(m)
					if err != nil {
						t.Fatal(err)
					}
					history[i] = SignedManifest{wire, reviewSign(t, c.distributor, ManifestDigest(wire))}
				}
				c.manifest.PreviousSHA256 = fingerprint(history[len(history)-1].Manifest)
				c.publish(t)
			}
			switch fault {
			case "target payload", "target expired", "revoked", "old rows":
			default:
				if preview, err := CatchUpPreviewSHA256(c.grant.Selection, history, c.packet.Manifest); err == nil || preview != "" {
					t.Fatal("unauthorized continuity proof received a preview")
				}
			}
			if got, err := c.catchUp(history); !errors.Is(err, ErrUnavailable) || got != (View{}) {
				t.Fatal("invalid continuity proof disclosed a view")
			}
		})
	}
}

func TestFeedCatchUpReauthorization(t *testing.T) {
	c := newReview(t)
	history := missedPublications(t, c, 1)
	calls := 0
	current := func() (Grant, error) {
		calls++
		if calls == 2 {
			c.now = c.now.Add(2 * time.Second)
			c.grant.Selection.PreviousGeneration++
		}
		return c.grant, nil
	}
	got, err := ReadCatchUp(c.reader, c.rows[0], c.rows[1], current, history, c.packet)
	if calls != 2 || !errors.Is(err, ErrUnavailable) || got != (View{}) {
		t.Fatal("checkpoint changed during catch-up")
	}
}
