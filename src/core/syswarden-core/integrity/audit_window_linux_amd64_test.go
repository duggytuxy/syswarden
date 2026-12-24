package integrity

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"
)

func TestAuditWindowBindsApprovalAndBoundaries(t *testing.T) {
	f := newMonitorFixture(t, 12)
	match := f.scan(t, nil)
	input := []AuditComparison{{Sequence: 4, Files: match.PrivateFiles()}}
	snap, err := f.log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyAuditWindow(f.record, snap.Start, snap.End, snap.Data, input)
	if err != nil || !slices.Equal(got, []ScanReport{{Sequence: 4, Stale: true, Complete: true}}) {
		t.Fatal("lost the approval or the first comparison", err)
	}
	for _, v := range []any{got[0], input[0]} {
		if raw, err := json.Marshal(v); err != nil || string(raw) != "{}" {
			t.Fatal("serialized private scan details")
		}
	}
	refuse := func(record BaselineRecord, start, end contracts.JournalCursor, data []byte) {
		t.Helper()
		if got, err := VerifyAuditWindow(record, start, end, data, input); err == nil || got != nil {
			t.Fatal("unbound window disclosed a scan")
		}
	}
	refuse(f.record, snap.Start, snap.End, snap.Data[:len(snap.Data)-1])
	refuse(f.record, f.start, snap.End, snap.Data)
	refuse(f.record, snap.Start, f.start, snap.Data)
	other := newMonitorFixture(t, 8)
	refuse(other.record, snap.Start, snap.End, snap.Data)
	changed := f.record
	changed.Before = other.before
	refuse(changed, snap.Start, snap.End, snap.Data)

	// Reframe each variant so the end cursor still authenticates the
	// supplied bytes. A second approval cannot silently change the scope.
	p := auditFixtureEntry{f.now, "baseline_proposed", fingerprint(f.record.Document)}
	a := auditFixtureEntry{f.now, "baseline_approved", f.record.Expected.RecordSHA256}
	stale := auditFixtureEntry{f.now, "fim_stale", a.ref}
	result := auditFixtureEntry{f.now, "fim_match", match.ObservationSHA256}
	for _, entries := range [][]auditFixtureEntry{
		{p, a}, {p, a, stale}, {p, a, stale, result, stale},
		{{f.now, p.code, fingerprint(other.record.Document)}, a, stale, result},
		{p, {f.now, a.code, other.record.Expected.RecordSHA256}, stale, result},
		{p, {f.now.Add(time.Second), a.code, a.ref}, stale, result},
		{p, a, {f.now, stale.code, other.record.Expected.RecordSHA256}, result},
		{p, a, stale, result, p, a},
	} {
		data, end := auditFixtureGroup(t, snap.Start, entries...)
		refuse(f.record, snap.Start, end, data)
	}
}

func TestAuditWindowPreservesEveryScan(t *testing.T) {
	f := newMonitorFixture(t, 24)
	first := f.scan(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	incomplete := func() Observation {
		t.Helper()
		out, err := f.m.Reconcile(ctx, f.record.Expected, nil)
		if !errors.Is(err, context.Canceled) || out.Complete {
			t.Fatal("expected an incomplete scan", err)
		}
		return out
	}
	f.hints(t, Hints{Overflow: true, Invalidated: true}, nil)
	gap := incomplete()
	f.restart(t, gap.Cursor)
	restarted := f.scan(t, nil)
	captureWrite(t, f.files, "monitored.conf", []byte("synthetic-change"))
	f.hints(t, Hints{Dirty: true}, nil)
	drift := f.scan(t, nil)
	proof := packageFixture(t, f.auth.Scope, drift.Head, drift.ObservationSHA256, f.now, "rpm")
	f.hints(t, Hints{Dirty: true}, nil)
	attributed := f.scan(t, proof)
	incomplete()
	snap, err := f.log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	input := []AuditComparison{
		{Sequence: 4, Files: first.PrivateFiles()}, {Sequence: 10, Files: restarted.PrivateFiles()},
		{Sequence: 11, Files: drift.PrivateFiles()}, {Sequence: 12, Files: attributed.PrivateFiles(), Package: proof},
	}
	want := []ScanReport{
		{Sequence: 4, Stale: true, Complete: true},
		{Sequence: 8, Overflow: true, Invalidated: true, ScanOnly: true},
		{Sequence: 10, Stale: true, Complete: true}, {Sequence: 11, Complete: true},
		{Sequence: 12, Complete: true}, {Sequence: 13},
	}
	read := func(inputs []AuditComparison) ([]ScanReport, error) {
		return VerifyAuditWindow(f.record, snap.Start, snap.End, snap.Data, inputs)
	}
	if got, err := read(input); err != nil || !slices.Equal(got, want) {
		t.Fatal("lost an interruption or the incomplete tail", err)
	}
	wrongRows := slices.Clone(input)
	wrongRows[2].Files = first.PrivateFiles()
	wrongPackage := slices.Clone(input)
	wrongPackage[3].Package = packageFixture(t, f.auth.Scope, drift.Head, drift.ObservationSHA256, f.now, "deb")
	for _, invalid := range [][]AuditComparison{
		input[1:], input[:3], {input[0], input[2], input[1], input[3]}, append(slices.Clone(input), input[3]),
		wrongRows, wrongPackage, make([]AuditComparison, MaxAuditScans+1),
	} {
		if got, err := read(invalid); err == nil || got != nil {
			t.Fatal("missing or substituted evidence disclosed part of the window")
		}
	}

	// Bound actual groups independently of the input count. An interrupted
	// window can have no complete comparisons and still carry many warnings.
	entries := []auditFixtureEntry{
		{f.now, "baseline_proposed", fingerprint(f.record.Document)},
		{f.now, "baseline_approved", f.record.Expected.RecordSHA256},
	}
	for i := 1; i <= MaxAuditScans+1; i++ {
		for _, code := range []string{"fim_stale", "fim_incomplete"} {
			entries = append(entries, auditFixtureEntry{f.now, code, f.record.Expected.RecordSHA256})
		}
		if i >= MaxAuditScans {
			data, end := auditFixtureGroup(t, snap.Start, entries...)
			got, err := VerifyAuditWindow(f.record, snap.Start, end, data, nil)
			if i == MaxAuditScans && (err != nil || len(got) != i) || i > MaxAuditScans && (err == nil || got != nil) {
				t.Fatal("incorrect scan limit", i, err)
			}
		}
	}
	entries = entries[:2]
	for range MaxAuditScans {
		for _, code := range []string{"fim_stale", "fim_overflow", "fim_invalidated", "fim_scan_only", "fim_incomplete"} {
			entries = append(entries, auditFixtureEntry{f.now, code, f.record.Expected.RecordSHA256})
		}
	}
	data, end := auditFixtureGroup(t, snap.Start, entries...)
	got, err := VerifyAuditWindow(f.record, snap.Start, end, data, nil)
	if err != nil || len(got) != MaxAuditScans || got[len(got)-1].Sequence != 2+5*MaxAuditScans {
		t.Fatal("lost the final group of a full window", err)
	}
}
