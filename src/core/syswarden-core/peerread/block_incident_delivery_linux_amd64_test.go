package peerread_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
	"syswarden-core/internal/fleetconsole"
	"syswarden-core/peerread"
)

func peerIncidentFixture(t *testing.T, scenario string) (peerread.SyntheticBlockReview, fleetconsole.BlockIncidentAccess, incident.ResponseBasis) {
	t.Helper()
	b, a := peerBlockFixture(t, scenario)
	a.Grant.ReadTrace = scenario != "limited"
	if scenario == "clear" {
		b.Records.Event.ClockQuality = "synchronized"
		digest, err := v5.DecisionEventSHA256(b.Records.Event)
		if err != nil {
			t.Fatal(err)
		}
		b.Records.Decision.Input.EventSHA256 = digest
		pins, err := b.Records.Pins()
		if err != nil {
			t.Fatal(err)
		}
		b.Selection.Pins, a.Grant.Selection.Pins = pins, pins
	}
	basis, pin := b.SignedBlockHistory(t, scenario != "clear")
	return b, fleetconsole.BlockIncidentAccess{Block: a, Replay: pin, ReadIncident: true}, basis
}

func TestFleetBlockIncidentSeparatesJournalCoverageAndTimeGrants(t *testing.T) {
	for _, scenario := range []string{"clear", "gaps", "limited", "denied", "cache", "unrecorded", "revoked", "canceled", "changed", "changed scope", "changed history", "final"} {
		t.Run(scenario, func(t *testing.T) {
			b, a, basis := peerIncidentFixture(t, scenario)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if scenario == "denied" {
				a.ReadIncident = false
			}
			var reads atomic.Int32
			calls := 0
			current := func() (fleetconsole.BlockIncidentAccess, error) {
				calls++
				if reads.Load() > 0 {
					switch scenario {
					case "revoked":
						a.ReadIncident = false
					case "changed":
						a.Replay.BasisSHA256 = strings.Repeat("a", 64)
					case "changed scope":
						a.Block.Grant.Peer.Scope.Ref = "different"
					case "final":
						if calls == 5 {
							a.Block.Grant.ReadTrace = false
						}
					}
				}
				return a, nil
			}
			page, err := fleetconsole.ReadPeerBlockIncidentPage(ctx, b.Reader, b.Row, current,
				func(lookup context.Context, pins v5.BlockPins, replay incident.BlockReplay) (v5.BlockRecords, incident.ResponseBasis, error) {
					reads.Add(1)
					if _, ok := lookup.Deadline(); !ok || pins != b.Selection.Pins || replay != a.Replay {
						t.Error("wrong peer selection")
					}
					h := basis
					if scenario == "canceled" {
						cancel()
					}
					if scenario == "changed history" {
						h.RequiredNativeSources = []string{"other"}
					}
					return b.Records, h, nil
				})
			noRead := scenario == "denied" || scenario == "cache" || scenario == "unrecorded"
			if noRead != (reads.Load() == 0) || reads.Load() > 1 {
				t.Fatal("wrong number of private reads")
			}
			if scenario != "gaps" && scenario != "limited" && scenario != "clear" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("unauthorized incident page")
				}
				return
			}
			if err != nil || calls != 5 {
				t.Fatal("missing peer incident", err)
			}
			html := string(page)
			for _, term := range []string{`id="incident-title" tabindex="-1"`, `href="#incident-link"`, "Journal window coverage", "Active control observed", "Timeline and deadlines"} {
				if !strings.Contains(html, term) {
					t.Fatal("missing navigation or coverage", term)
				}
			}
			gaps := scenario != "clear"
			for _, term := range []string{"Review gaps", "Expected evaluations</dt><dd>2", "Unbound evaluations</dt><dd>1", "Missing relationships</dt><dd>1", "Contrary assessments</dt><dd>1", "One required source is missing", "sensor clock is uncertain"} {
				if strings.Contains(html, term) != gaps {
					t.Fatal("incorrect gap disclosure", term)
				}
			}
			if strings.Contains(html, "No flagged gaps") == gaps {
				t.Fatal("wrong replay state")
			}
			for _, term := range []string{b.Records.Event.ReceivedAt, b.Records.Decision.EvaluatedAt, "Policy decision: block"} {
				if strings.Contains(html, term) != a.Block.Grant.ReadTrace {
					t.Fatal("extra time disclosure")
				}
			}
			id, err := incident.EvaluationIncidentID(b.Records.Decision.Identity, a.Replay.Selected.Event)
			if err != nil {
				t.Fatal(err)
			}
			for _, private := range []string{id, a.Replay.BasisSHA256, a.Replay.CheckpointSHA256, b.Records.Event.Provenance.SourceID.Value, b.Records.Decision.DecisionID, b.Records.Event.EventID.Value, b.Records.Control.ObserverID, "sensor.missing", "<script", "<form"} {
				if strings.Contains(html, private) {
					t.Fatal("private correlation field or interaction")
				}
			}
			ordinary, err := fleetconsole.RenderPeerBlock(ctx, b.Reader, b.Row, b.Records, func() (fleetconsole.BlockAccess, error) { return a.Block, nil })
			if err != nil || strings.Contains(string(ordinary), "incident-link") || strings.Contains(string(ordinary), "Incident evidence") {
				t.Fatal("ordinary disclosure changed", err)
			}
		})
	}
}
