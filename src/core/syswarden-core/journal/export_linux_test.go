package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
)

func exportSource(t *testing.T, dir *os.File, count int) (Snapshot, contracts.JournalExportContext) {
	t.Helper()
	s := create(t, dir, testLimits())
	for range count {
		appendEvent(t, s)
	}
	snap := freeze(t, s)
	cp, sig, ctx := signed(t, snap)
	pub, err := s.PublishCheckpoint(cp, sig, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	return snap, contracts.JournalExportContext{
		Source: ctx, ExpectedNext: pub.Next,
		MaxBytes: testLimits().MaxBytes, MaxFrames: testLimits().MaxFrames,
	}
}

func TestReadPublishedWindow(t *testing.T) {
	for _, count := range []int{0, 3} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			dir, _ := testDirectory(t)
			snap, trust := exportSource(t, dir, count)
			checkpoint, signature, _ := signed(t, snap)
			for range 2 {
				window, err := ReadPublishedWindow(dir, testName, trust)
				if err != nil || !bytes.Equal(window.Data, snap.Data) ||
					!bytes.Equal(window.Checkpoint, checkpoint) || !bytes.Equal(window.Signature, signature) {
					t.Fatal("reader changed the signed publication", err)
				}
				wire, err := json.Marshal(window)
				if err != nil || string(wire) != "{}" {
					t.Fatal("private window entered JSON", err)
				}
				receipt, err := ExportPublishedSegment(dir, testName, trust)
				if err != nil || contracts.VerifyJournalExport(receipt, window.Data, window.Checkpoint, window.Signature, trust) != nil {
					t.Fatal("digest-only export disagreed with the private window", err)
				}
				clear(window.Data)
				clear(window.Checkpoint)
				clear(window.Signature)
			}
		})
	}
}

func requireWindowFailure(t *testing.T, dir *os.File, trust contracts.JournalExportContext, want error) {
	t.Helper()
	window, err := ReadPublishedWindow(dir, testName, trust)
	if err == nil || (want != nil && !errors.Is(err, want)) ||
		window.Data != nil || window.Checkpoint != nil || window.Signature != nil {
		t.Fatal("private reader failed to withhold the entire window", err)
	}
}

func TestReadPublishedWindowExactAnchors(t *testing.T) {
	dir, _ := testDirectory(t)
	snap, trust := exportSource(t, dir, 2)
	changed := trust
	changed.Source.Anchor.NextSequence++
	requireWindowFailure(t, dir, changed, contracts.ErrCheckpointNotAuthorized)
	changed = trust
	changed.ExpectedNext.PreviousSHA256 = trust.Source.Anchor.PreviousSHA256
	requireWindowFailure(t, dir, changed, contracts.ErrJournalExportAnchor)
	changed = trust
	changed.ExpectedNext.Cursor.NextSequence++
	requireWindowFailure(t, dir, changed, contracts.ErrJournalExportAnchor)
	changed = trust
	changed.MaxBytes = len(snap.Data) - 1
	requireWindowFailure(t, dir, changed, ErrUnsafeStorage)
}

func TestExportPublishedSegmentRoundTrip(t *testing.T) {
	for _, count := range []int{0, 3} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			dir, path := testDirectory(t)
			snap, trust := exportSource(t, dir, count)
			cp, sig, _ := signed(t, snap)
			_, final := checkpointNames(testName)
			before := readFile(t, filepath.Join(path, final))
			locked, err := OpenPublishedSegment(dir, testName, trust.Source, testLimits())
			if err != nil {
				t.Fatal(err)
			}
			if got, err := ExportPublishedSegment(dir, testName, trust); got != nil || !errors.Is(err, ErrLocked) {
				t.Fatal("export bypassed the cooperating reader lock", err)
			}
			requireWindowFailure(t, dir, trust, ErrLocked)
			if err = locked.Close(); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				got, err := ExportPublishedSegment(dir, testName, trust)
				if err != nil || len(got) > contracts.MaxJournalExportBytes ||
					contracts.VerifyJournalExport(got, snap.Data, cp, sig, trust) != nil {
					t.Fatal("published export failed independent verification", err)
				}
				if bytes.Contains(got, []byte("fixture")) || bytes.Contains(got, []byte(testName)) {
					t.Fatal("source identity leaked")
				}
				got[0] ^= 1
			}
			if !bytes.Equal(before, readFile(t, filepath.Join(path, final))) ||
				!bytes.Equal(snap.Data, readFile(t, filepath.Join(path, testName))) {
				t.Fatal("export modified the publication")
			}
		})
	}
}

func TestExportPublishedSegmentRejectsIncompleteHistory(t *testing.T) {
	for _, name := range []string{"pending", "segment", "checkpoint", "short", "bad-mode", "unapproved", "limit", "missing"} {
		t.Run(name, func(t *testing.T) {
			dir, path := testDirectory(t)
			snap, trust := exportSource(t, dir, 2)
			pending, final := checkpointNames(testName)
			checkpoint := filepath.Join(path, final)
			segment := filepath.Join(path, testName)
			var err error
			switch name {
			case "pending":
				err = os.WriteFile(filepath.Join(path, pending), []byte("interrupted"), 0600)
			case "segment":
				snap.Data[len(snap.Data)-1] ^= 1
				err = os.WriteFile(segment, snap.Data, 0600)
			case "checkpoint":
				raw := readFile(t, checkpoint)
				raw[len(raw)-1] ^= 1
				err = os.WriteFile(checkpoint, raw, 0600)
			case "short":
				err = os.Truncate(segment, int64(len(snap.Data)-1))
			case "bad-mode":
				err = chmodFixture(checkpoint, 0644)
			case "unapproved":
				trust.ExpectedNext = contracts.JournalCheckpointAnchor{}
			case "limit":
				trust.MaxFrames = 1
			case "missing":
				err = os.Rename(checkpoint, filepath.Join(path, pending))
			}
			if err != nil {
				t.Fatal(err)
			}
			before := readFile(t, segment)
			if out, err := ExportPublishedSegment(dir, testName, trust); err == nil || out != nil {
				t.Fatal("released bytes for incomplete or unapproved history")
			}
			requireWindowFailure(t, dir, trust, nil)
			if !bytes.Equal(before, readFile(t, segment)) {
				t.Fatal("failed export repaired or removed evidence")
			}
			guard, err := openDirectory(dir)
			if err != nil {
				t.Fatal("failed export retained its lock", err)
			}
			if err = guard.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestExportPublishedSegmentLateFailure(t *testing.T) {
	for _, name := range []string{"pending", "checkpoint", "same-stamp", "close"} {
		t.Run(name, func(t *testing.T) {
			dir, path := testDirectory(t)
			_, trust := exportSource(t, dir, 1)
			s, err := acquire(dir, testName, trust.Source.Anchor.Cursor, testLimits(), false)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			pending, final := checkpointNames(testName)
			inner := s.file
			calls := 0
			s.file = &faultFile{segmentFile: inner, read: func(buf []byte, off int64) (int, error) {
				n, readErr := inner.ReadAt(buf, off)
				calls++
				if calls == 1 {
					switch name {
					case "pending":
						if e := os.WriteFile(filepath.Join(path, pending), []byte("partial"), 0600); e != nil {
							t.Fatal(e)
						}
					case "checkpoint":
						if e := os.Rename(filepath.Join(path, final), filepath.Join(path, "preserved")); e != nil {
							t.Fatal(e)
						}
					}
				}
				if name == "same-stamp" && calls == 2 && n != 0 {
					buf[0] ^= 1
				}
				return n, readErr
			}, close: func() error {
				closeErr := inner.Close()
				if name == "close" {
					return errors.Join(closeErr, unix.EIO)
				}
				return closeErr
			}}
			out, err := s.exportAndClose(trust)
			if out != nil || err == nil || calls == 0 || s.file != nil {
				t.Fatal("late failure released a receipt or private window, or retained the handle", err)
			}
			if name == "close" && !errors.Is(err, unix.EIO) {
				t.Fatal("lost descriptor close failure", err)
			}
		})
	}
}
