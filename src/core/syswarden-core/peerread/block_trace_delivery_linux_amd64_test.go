package peerread_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/fleetconsole"
)

func TestFleetPeerBlockTraceRechecksAccessAcrossPrivateLookup(t *testing.T) {
	for _, scenario := range []string{"current", "ordinary", "denied", "cache", "unbound", "canceled", "revoked", "replaced", "final"} {
		t.Run(scenario, func(t *testing.T) {
			b, a := peerBlockFixture(t, scenario)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a.Grant.ReadTrace = scenario != "ordinary"
			switch scenario {
			case "denied":
				a.Grant.ReadReason = false
			case "unbound":
				a.Grant.Peer.Revision++
			}
			var reads atomic.Int32
			calls := 0
			page, err := fleetconsole.ReadPeerBlockPage(ctx, b.Reader, b.Row, func() (fleetconsole.BlockAccess, error) {
				calls++
				if scenario == "revoked" && reads.Load() > 0 || scenario == "final" && calls == 5 {
					a.Grant.ReadTrace = false
				}
				if scenario == "replaced" && reads.Load() > 0 {
					a.Grant.Selection.Pins.Event[0] ^= 1
				}
				return a, nil
			}, func(lookup context.Context, pins v5.BlockPins) (v5.BlockRecords, error) {
				reads.Add(1)
				if _, ok := lookup.Deadline(); !ok || pins != b.Selection.Pins {
					t.Error("unbound lookup")
				}
				if scenario == "canceled" {
					cancel()
				}
				return b.Records, nil
			})
			if (scenario == "denied" || scenario == "cache" || scenario == "unbound") != (reads.Load() == 0) || reads.Load() > 1 {
				t.Fatal("unexpected record read")
			}
			if scenario != "current" && scenario != "ordinary" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("partial peer page disclosed")
				}
				return
			}
			html := string(page)
			if err != nil || calls != 5 || !strings.Contains(html, "same signed collection window") {
				t.Fatal("missing peer context", err)
			}
			for _, term := range []string{"Connection report received", "Policy decision: block", b.Records.Decision.EvaluatedAt, b.Records.Event.ReceivedAt} {
				if strings.Contains(html, term) != a.Grant.ReadTrace {
					t.Fatal("wrong trace disclosure")
				}
			}
			for _, term := range []string{b.Records.Event.EventID.Value, b.Records.Event.Provenance.SourceID.Value, b.Records.Decision.DecisionID, b.Binding.Report.SnapshotID, b.Records.Control.CollectedAt} {
				if strings.Contains(html, term) {
					t.Fatal("private correlation field")
				}
			}
		})
	}
}
