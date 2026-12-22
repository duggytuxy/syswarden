//go:build linux && amd64

package incident

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func historySelection(examples ...proofExample) ([]IntegrityPoint, IntegrityHistoryGrant) {
	var points []IntegrityPoint
	grant := IntegrityHistoryGrant{AllowHistory: true}
	var now time.Time
	for _, e := range examples {
		if e.grant.Now.After(now) {
			now = e.grant.Now
		}
	}
	for _, e := range examples {
		points = append(points, IntegrityPoint{Publication: e.publication, Proof: e.wire, Trust: e.trust})
		g := e.pageGrant()
		g.Permit.Now = now
		grant.Pages = append(grant.Pages, g)
	}
	return points, grant
}

func checkIntegrityHistory(t *testing.T, examples ...proofExample) {
	t.Helper()
	points, grant := historySelection(examples...)
	now := grant.Pages[0].Permit.Now
	grant.Pages[1].ValidUntil = now.Unix() + 8
	// A different ordering of the same required source set is valid.
	sources := slices.Clone(points[1].Publication.Plan.RequiredNativeSources)
	slices.Reverse(sources)
	points[1].Publication.Plan.RequiredNativeSources = sources
	calls := 0
	history, err := ReviewIntegrityHistory(points, func() (IntegrityHistoryGrant, error) {
		calls++
		return grant, nil
	})
	want := []IntegritySignals{{Stale: 1, Overflow: 1, Invalidated: 1, ScanOnly: 1, Incomplete: 1}, {}}
	if err != nil || history.Edges != nil || history.Timeline != nil || len(history.Reviews) != 3 || !slices.Equal(history.Between, want) ||
		history.Until != grant.Pages[1].ValidUntil || history.Reviews[0].Sequence != 4 ||
		history.Reviews[1].Sequence != 10 || history.Reviews[2].Sequence != 11 || history.Reviews[2].Content != 1 {
		t.Fatal("lost order, gap or display deadline", err)
	}
	for _, review := range history.Reviews {
		if review.Stale != 2 || review.Incomplete != 2 || review.Contradicting != 1 || review.MissingSources != 1 {
			t.Fatal("window signals or missing evidence changed")
		}
	}
	for _, value := range []any{history, grant, history.Between[0]} {
		if raw, err := json.Marshal(value); err != nil || string(raw) != "{}" {
			t.Fatal("serialized private history")
		}
	}

	t.Run("authorize edge signals separately", func(t *testing.T) {
		for _, start := range []int{0, 1} {
			g := grant
			g.AllowEdges = true
			g.Pages = g.Pages[start:]
			got, err := ReviewIntegrityHistory(points[start:], func() (IntegrityHistoryGrant, error) { return g, nil })
			before := IntegritySignals{Stale: 1}
			if start == 1 {
				before = want[0]
				before.Stale++
			}
			if err != nil || got.Edges == nil || got.Timeline != nil || got.Edges.Before != before || got.Edges.After != (IntegritySignals{Incomplete: 1}) ||
				!slices.Equal(got.Between, want[start:]) || got.Until != history.Until {
				t.Fatal("edge signals lost, duplicated or included in the wrong interval", got.Edges, err)
			}
			if raw, err := json.Marshal(got.Edges); err != nil || string(raw) != "{}" {
				t.Fatal("serialized private edge counts")
			}
		}
	})

	t.Run("authorize ordered signals separately", func(t *testing.T) {
		g := grant
		g.AllowTimeline = true
		got, err := ReviewIntegrityHistory(points, func() (IntegrityHistoryGrant, error) { return g, nil })
		if err != nil || got.Edges != nil || len(got.Timeline) != 2 || !slices.Equal(got.Reviews, history.Reviews) ||
			!slices.Equal(got.Between, want) || got.Until != history.Until {
			t.Fatal("timeline changed the authorized history", err)
		}
		first, second := got.Timeline[0], got.Timeline[1]
		if first.After != 4 || first.Before != 10 || first.Omitted != 0 || len(first.Signals) != 5 ||
			second.After != 10 || second.Before != 11 || second.Omitted != 0 || len(second.Signals) != 0 {
			t.Fatal("timeline crossed a comparison boundary")
		}
		for i, code := range []string{"fim_overflow", "fim_invalidated", "fim_scan_only", "fim_incomplete", "fim_stale"} {
			if first.Signals[i] != (IntegritySignal{Sequence: uint64(5 + i), Code: code, ReferencesBaseline: true}) {
				t.Fatal("signal lost its position or approval reference", i)
			}
		}
		for _, value := range []any{g, got, first, first.Signals[0]} {
			if raw, err := json.Marshal(value); err != nil || string(raw) != "{}" {
				t.Fatal("serialized private timeline")
			}
		}
	})

	for _, name := range []string{"omitted middle", "edges revoked", "edges added", "timeline revoked", "timeline added",
		"reversed", "duplicate", "pages only", "one", "too many", "revoked", "expired", "grant reuse", "proof reuse", "bad middle signature"} {
		t.Run(name, func(t *testing.T) {
			in, g := slices.Clone(points), grant
			in[1].Proof = bytes.Clone(points[1].Proof)
			g.Pages = slices.Clone(grant.Pages)
			g.AllowEdges = name == "edges revoked"
			g.AllowTimeline = name != "timeline added"
			switch name {
			case "omitted middle":
				in = slices.Delete(in, 1, 2)
				g.Pages = slices.Delete(g.Pages, 1, 2)
			case "reversed":
				slices.Reverse(in)
				slices.Reverse(g.Pages)
			case "duplicate":
				in[2], g.Pages[2] = in[0], g.Pages[0]
			case "one":
				in, g.Pages = in[:1], g.Pages[:1]
			case "too many":
				in = make([]IntegrityPoint, MaxIntegrityPoints+1)
			case "pages only":
				g.AllowHistory = false
			case "bad middle signature":
				in[1].Proof[len(in[1].Proof)-1] ^= 1
				g.Pages[1].ProofSHA256 = proofSHA256(in[1].Proof)
			}
			n := 0
			got, err := ReviewIntegrityHistory(in, func() (IntegrityHistoryGrant, error) {
				n++
				if n == calls {
					switch name {
					case "edges added", "edges revoked":
						g.AllowEdges = !g.AllowEdges
					case "timeline added", "timeline revoked":
						g.AllowTimeline = !g.AllowTimeline
					case "expired":
						for i := range g.Pages {
							g.Pages[i].Permit.Now = now.Add(8 * time.Second)
						}
					case "revoked":
						g.AllowHistory = false
					case "grant reuse":
						g.Pages[1].ValidUntil++
					case "proof reuse":
						in[1].Proof[0] ^= 1
					}
				}
				return g, nil
			})
			if err != ErrIntegrityRead || got.Reviews != nil || got.Edges != nil || got.Timeline != nil || got.Between != nil || got.Until != 0 {
				t.Fatal("disclosed partial or unauthorized history")
			}
		})
	}
}

func TestIntegrityProofBorrowedInputs(t *testing.T) {
	c := newProofExample(t, publishedReviewFixture(t))
	for _, operation := range []IntegrityOperation{SignRedacted, VerifyPrivate} {
		sensitive := c.wire
		if operation == SignRedacted {
			sensitive = c.signer
		}
		for name, input := range map[string][]byte{
			"signing key or proof": sensitive,
			"approval":             c.publication.Evidence.Approval.Document,
			"journal authority":    c.publication.Plan.Trust.Source.Authority.PublicKey,
			"native claim":         c.publication.Evidence.Claims[0],
			"trust signature":      c.trust.Signature,
		} {
			t.Run(string(operation)+"/"+name, func(t *testing.T) {
				for _, stage := range []int{1, 2, 3} {
					calls := 0
					current := func() (IntegrityPermit, error) {
						calls++
						if calls == stage {
							input[0] ^= 1
						}
						return c.permit(operation)()
					}
					if operation == SignRedacted {
						if wire, err := c.publication.Sign(current, c.trust, c.signer); err != ErrIntegrityRead || wire != nil {
							t.Fatal("signed changed evidence", stage)
						}
					} else {
						result, err := c.publication.Verify(c.wire, current, c.trust)
						denyIntegrityResult(t, result, err)
					}
					if calls != stage {
						t.Fatal("continued after input substitution", stage)
					}
					input[0] ^= 1
				}
			})
		}
	}
	if _, err := c.verify(); err != nil {
		t.Fatal("original proof or evidence changed", err)
	}
}
