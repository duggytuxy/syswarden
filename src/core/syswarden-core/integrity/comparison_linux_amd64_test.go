package integrity

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"
)

func comparisonFrame(t *testing.T, f *monitorFixture, out Observation) (contracts.JournalCursor, []byte) {
	t.Helper()
	snap, err := f.log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	scan, err := contracts.ReadEventJournalSegment(snap.Data, contracts.JournalReadContext{
		Start: auditFixtureCursor(), MaxBytes: contracts.MaxJournalScanBytes, MaxFrames: contracts.MaxJournalScanFrames,
	}, out.Cursor)
	if err != nil || len(scan.Records) == 0 {
		t.Fatal("missing comparison frame", err)
	}
	last := scan.Records[len(scan.Records)-1]
	cursor := out.Cursor
	cursor.NextSequence--
	cursor.PreviousSHA256 = last.Header.PreviousSHA256
	return cursor, last.Payload
}

func TestVerifyComparisonRetainedSelection(t *testing.T) {
	f := newMonitorFixture(t, 16)
	match := f.scan(t, nil)
	cursor, payload := comparisonFrame(t, f, match)
	files := match.PrivateFiles()
	if len(files) != 1 || files[0].Path != "monitored.conf" {
		t.Fatal("selection unavailable")
	}
	wire, err := json.Marshal(match)
	if err != nil || bytes.Contains(wire, []byte(files[0].Path)) || bytes.Contains(wire, []byte(files[0].SHA256)) {
		t.Fatal("private selection exposed in JSON")
	}
	files[0].Path = "changed"
	if err := f.files.Remove("monitored.conf"); err != nil {
		t.Fatal(err)
	}
	got, err := VerifyComparison(f.record, match.PrivateFiles(), cursor, payload, nil)
	if err != nil || len(got.Changes) != 0 || got.Manager != "unknown" {
		t.Fatal("retained match changed after mutation", err)
	}
	f.now = f.now.Add(ApprovalLifetime + time.Minute)
	missing := f.scan(t, nil)
	cursor, payload = comparisonFrame(t, f, missing)
	got, err = VerifyComparison(f.record, missing.PrivateFiles(), cursor, payload, nil)
	if err != nil || !slices.Equal(got.Changes, []Change{{Missing: true}}) || got.Manager != "unknown" {
		t.Fatal("missing file or historical approval lost", err)
	}
}

func TestVerifyComparisonRequiresMatchingPackageEvidence(t *testing.T) {
	f := newMonitorFixture(t, 16)
	captureWrite(t, f.files, "monitored.conf", []byte("synthetic-update"))
	first := f.scan(t, nil)
	before, original := comparisonFrame(t, f, first)
	proof := packageFixture(t, f.auth.Scope, first.Head, first.ObservationSHA256, f.now, "rpm")
	f.now = first.NextScan
	second := f.scan(t, proof)
	cursor, payload := comparisonFrame(t, f, second)
	check := func(at contracts.JournalCursor, data []byte, evidence *PackageEvidence, manager string) {
		t.Helper()
		got, err := VerifyComparison(f.record, second.PrivateFiles(), at, data, evidence)
		if err != nil || got.Manager != manager || !slices.Equal(got.Changes, []Change{{Content: true}}) {
			t.Fatal("changed drift or unsupported package association", err)
		}
	}
	check(before, original, proof, "unknown")
	check(cursor, payload, proof, "rpm")
	check(cursor, payload, nil, "unknown")
	check(cursor, payload, packageFixture(t, f.auth.Scope, first.Head, first.ObservationSHA256, f.now, "apk"), "unknown")
	check(cursor, payload, packageFixture(t, f.auth.Scope, first.Head, first.ObservationSHA256, f.now.Add(-PackageLifetime), "rpm"), "unknown")
	bad := *proof
	bad.Authority.PublicKey = f.auth.PublicKey
	check(cursor, payload, &bad, "unknown")
	proof.Signature[0] ^= 1
	check(cursor, payload, proof, "unknown")
}

func TestVerifyComparisonBindsExactJournalEvent(t *testing.T) {
	f := newMonitorFixture(t, 16)
	out := f.scan(t, nil)
	cursor, payload := comparisonFrame(t, f, out)
	files := out.PrivateFiles()
	reject := func(r BaselineRecord, rows []File, at contracts.JournalCursor, data []byte) {
		t.Helper()
		got, err := VerifyComparison(r, rows, at, data, nil)
		if err == nil || got.Changes != nil || got.Manager != "" {
			t.Fatal("unbound comparison returned a result")
		}
	}
	for _, change := range []func(*BaselineRecord){
		func(r *BaselineRecord) { r.Before.Generation++ },
		func(r *BaselineRecord) { r.Expected.RecordSHA256 = fingerprint([]byte("other")) },
		func(r *BaselineRecord) { r.Signature = nil },
		func(r *BaselineRecord) { r.Authority.OperatorID = "another" },
	} {
		r := f.record
		change(&r)
		reject(r, files, cursor, payload)
	}
	reject(f.record, files, out.Cursor, payload)
	reject(f.record, files, cursor, append([]byte(" "), payload...))
	reject(f.record, nil, cursor, payload)
	reject(f.record, append(slices.Clone(files), files...), cursor, payload)
	foreign := cursor
	foreign.Identity.Epoch = "other"
	unavailable := contracts.Field{State: contracts.Unavailable}
	data, err := encodeIntegrityEvent(foreign, f.now, "fim_match", out.ObservationSHA256, unavailable)
	if err != nil {
		t.Fatal(err)
	}
	reject(f.record, files, foreign, data)
	// Even a self-consistent digest cannot authorize another selection or
	// convert a partially populated row into a missing entry.
	for _, change := range []func(*File){
		func(row *File) { row.Path = "other.conf" },
		func(row *File) { row.Inode = "" },
		func(row *File) { row.Size = "1048577" },
		func(row *File) { row.Mode = "0644" },
	} {
		rows := slices.Clone(files)
		change(&rows[0])
		data, err := encodeIntegrityEvent(cursor, f.now, "fim_drift", observationDigest(out.Head, rows), unavailable)
		if err != nil {
			t.Fatal(err)
		}
		reject(f.record, rows, cursor, data)
	}
	event, err := contracts.DecodeEvent(payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*contracts.Event){
		func(e *contracts.Event) { e.Provenance.SourceID.Value = "other" },
		func(e *contracts.Event) { e.ReceivedAt = f.now.Add(-time.Nanosecond).Format(time.RFC3339Nano) },
		func(e *contracts.Event) { e.ObservationCode.Value = "fim_drift" },
		func(e *contracts.Event) { e.ObservationCode.Value = "fim_incomplete" },
		func(e *contracts.Event) { e.EvidenceRef.Value = f.record.Expected.RecordSHA256 },
		func(e *contracts.Event) { e.ClockQuality = "synchronized" },
		func(e *contracts.Event) { e.ActionRef = contracts.Field{State: contracts.Present, Value: "other"} },
		func(e *contracts.Event) {
			e.Context.Attribution = contracts.Field{State: contracts.Present, Value: "deb." + strings.Repeat("a", 64)}
		},
	} {
		e := event
		change(&e)
		data, err := contracts.EncodeEvent(e)
		if err != nil {
			t.Fatal(err)
		}
		reject(f.record, files, cursor, data)
	}
}

func TestVerifyComparisonRejectsMalformedDriftAttribution(t *testing.T) {
	f := newMonitorFixture(t, 8)
	captureWrite(t, f.files, "monitored.conf", []byte("synthetic-update"))
	out := f.scan(t, nil)
	cursor, _ := comparisonFrame(t, f, out)
	for _, claim := range []contracts.Field{
		{State: contracts.Missing},
		{State: contracts.Stale, Value: "rpm." + strings.Repeat("a", 64)},
		{State: contracts.Present, Value: "rpm." + strings.Repeat("0", 64)},
		{State: contracts.Present, Value: "rpm." + strings.Repeat("A", 64)},
		{State: contracts.Present, Value: "other." + strings.Repeat("a", 64)},
		{State: contracts.Present, Value: "apk"},
	} {
		payload, err := encodeIntegrityEvent(cursor, f.now, "fim_drift", out.ObservationSHA256, claim)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyComparison(f.record, out.PrivateFiles(), cursor, payload, nil); err != ErrComparison {
			t.Fatal("invalid journal attribution accepted", err)
		}
	}
}
