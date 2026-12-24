//go:build linux && amd64

package incident

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"

	"syswarden-core/integrity"
	"syswarden-core/observation"
)

func TestIntegrityHistoryScanAudit(t *testing.T) {
	first, second := publishedComparisons(t, os.Remove)
	points, grant := historySelection(newProofExample(t, first), newProofExample(t, second))
	grant.AllowEdges, grant.AllowTimeline = true, true
	grant.Pages[0].ValidUntil = grant.Pages[0].Permit.Now.Unix() + 8
	native := observation.NativeSources{
		Logs: observation.NativeUnknown, Audit: observation.NativeObserved, Filtering: observation.NativeUnavailable,
		Notifications: observation.NativeObserved, Reconciliation: observation.NativeObserved,
	}
	assessment := observation.Assess(observation.Request{}, native)
	ordinary, err := ReviewIntegrityHistory(points, func() (IntegrityHistoryGrant, error) { return grant, nil })
	if err != nil || ordinary.Scans != nil {
		t.Fatal("ordinary history granted scan details", err)
	}
	if d, n, ok := ordinary.FileCoverage(assessment); ok || d != "" || n != (observation.NativeSources{}) {
		t.Fatal("history without a scan audit released coverage")
	}

	grant.AllowScanAudit = true
	calls := 0
	history, err := ReviewIntegrityHistory(points, func() (IntegrityHistoryGrant, error) {
		calls++
		return grant, nil
	})
	want := []integrity.ScanReport{
		{Sequence: 4, Complete: true, Stale: true},
		{Sequence: 7, Complete: true, Stale: true, ScanOnly: true},
	}
	if err != nil || !slices.Equal(history.Scans, want) || len(history.Reviews) != 2 || !slices.Equal(history.Reviews, ordinary.Reviews) ||
		history.Until != grant.Pages[0].ValidUntil || history.Reviews[1].Missing != 1 || history.Reviews[1].MissingSources != 1 {
		t.Fatal("audit changed historical facts or their disclosure deadline", err)
	}
	if raw, err := json.Marshal(history); err != nil || string(raw) != "{}" {
		t.Fatal("serialized a private scan history")
	}
	clear(history.Scans)
	clear(history.Reviews)
	expected := native
	expected.Notifications, expected.Reconciliation = observation.NativeDegraded, observation.NativeDegraded
	if d, n, ok := history.FileCoverage(assessment); !ok || d != observation.NotRequested || n != expected {
		t.Fatal("display changes cleared verified interruptions")
	}

	for _, test := range []string{"without edges", "without timeline", "final revocation", "late addition"} {
		t.Run(test, func(t *testing.T) {
			g := grant
			g.AllowEdges = test != "without edges"
			g.AllowTimeline = test != "without timeline"
			g.AllowScanAudit = test != "late addition"
			current := 0
			got, err := ReviewIntegrityHistory(points, func() (IntegrityHistoryGrant, error) {
				current++
				if current == calls {
					g.AllowScanAudit = test != "final revocation"
				}
				return g, nil
			})
			if err != ErrIntegrityRead || !reflect.DeepEqual(got, IntegrityHistory{}) {
				t.Fatal("changed disclosure authority released a partial audit")
			}
		})
	}
}
