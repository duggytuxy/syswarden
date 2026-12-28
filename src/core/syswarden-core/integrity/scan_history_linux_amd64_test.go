package integrity

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

func TestMonitorReceiptsReplayEveryAttempt(t *testing.T) {
	f := newMonitorFixture(t, 24)
	match := f.scan(t, nil)
	idle, err := f.m.Poll(t.Context(), match.Head, nil)
	if err != nil || idle.Scanned {
		t.Fatal("expected an idle poll", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	interrupted := func() Observation {
		t.Helper()
		out, err := f.m.Reconcile(ctx, match.Head, nil)
		if !errors.Is(err, context.Canceled) || out.Complete {
			t.Fatal("missing scan interruption", err)
		}
		return out
	}
	gap := interrupted()
	captureWrite(t, f.files, "monitored.conf", []byte("changed during gap"))
	drift := f.scan(t, nil)
	tail := interrupted()
	snap, err := f.log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	input := []Observation{match, gap, drift, tail}
	collect := func(scans []Observation) (ScanHistory, error) {
		return CollectScans(match.Head, f.start, snap.End, scans)
	}
	changed := gap
	changed.Complete = true
	substitute := drift
	substitute.Cursor = gap.Cursor
	for _, bad := range [][]Observation{
		nil, make([]Observation, MaxAuditScans+1), input[:3], input[1:],
		{match, drift, tail}, {match, gap, gap, drift, tail}, {match, drift, gap, tail},
		{match, idle, gap, drift, tail}, {match, changed, drift, tail}, {match, substitute, drift, tail},
	} {
		if h, err := collect(bad); err == nil || h.scans != nil {
			t.Fatal("released a partial or substituted interval")
		}
	}
	other := match.Head
	other.Generation++
	if _, err := CollectScans(other, f.start, snap.End, input); err == nil {
		t.Fatal("accepted a different approval")
	}
	ref, err := drift.ComparisonReference()
	if err != nil {
		t.Fatal(err)
	}
	match.Stale = false
	input[0] = match
	history, err := collect(input)
	if err != nil {
		t.Fatal(err)
	}
	clear(input)
	envelope := struct{ History ScanHistory }{history}
	if raw, err := json.Marshal(&envelope); err != nil || string(raw) != `{"History":{}}` {
		t.Fatal("serialized a private monitor history", err)
	}
	rows, end, err := history.Comparison(ref)
	if err != nil || end != drift.Cursor || !slices.Equal(rows, drift.PrivateFiles()) {
		t.Fatal("missed the acknowledged comparison", err)
	}
	clear(rows)
	reports, err := history.VerifyAudit(f.record, snap.Start, snap.End, snap.Data)
	if err != nil || !slices.Equal(reports, []ScanReport{
		{Sequence: 4, Complete: true, Stale: true}, {Sequence: 5}, {Sequence: 6, Complete: true}, {Sequence: 7},
	}) {
		t.Fatal("lost an interruption or private rows", err)
	}
	partial, err := CollectScans(match.Head, match.Cursor, snap.End, []Observation{gap, drift, tail})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := partial.VerifyAudit(f.record, snap.Start, snap.End, snap.Data); err == nil || got != nil {
		t.Fatal("accepted a suffix as the complete audit")
	}
	if got, err := history.VerifyAudit(f.record, snap.Start, snap.End, snap.Data[:len(snap.Data)-1]); err == nil || got != nil {
		t.Fatal("released an incomplete audit")
	}
}
