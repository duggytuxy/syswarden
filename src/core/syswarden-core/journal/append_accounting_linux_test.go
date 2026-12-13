package journal

import (
	"bytes"
	"errors"
	"math"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
)

func TestSegmentAppendAccountingHandleLifetime(t *testing.T) {
	dir, _ := testDirectory(t)
	s := create(t, dir, testLimits())
	payload := event(t)
	if got, err := s.Append(startCursor(), nil); !errors.Is(err, contracts.ErrInvalidJournalEvent) || got != (Receipt{}) {
		t.Fatal("invalid observation accepted", err)
	}
	first := appendEvent(t, s)
	if got, err := s.Append(startCursor(), payload); !errors.Is(err, ErrConflict) || got != (Receipt{}) {
		t.Fatal("old cursor accepted", err)
	}
	cp, sig, ctx := signed(t, freeze(t, s))
	if got, err := s.Append(first.End, payload); !errors.Is(err, ErrSealed) || got != (Receipt{}) {
		t.Fatal("frozen append accepted", err)
	}
	want := AppendAccounting{Attempts: 4, Acknowledged: 1, Invalid: 1, Conflicts: 1, Unavailable: 1}
	if got := s.AppendAccounting(); got != want {
		t.Fatalf("unexpected accounting %+v", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Append(first.End, payload); !errors.Is(err, ErrClosed) || got != (Receipt{}) {
		t.Fatal("closed append accepted", err)
	}
	want.Attempts++
	want.Unavailable++
	reader, err := OpenSealedSegment(dir, testName, cp, sig, ctx, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	}()
	if snapshot(t, reader).Receipt != first || reader.AppendAccounting() != (AppendAccounting{}) || s.AppendAccounting() != want {
		t.Fatal("reopen confused authenticated history with local attempts")
	}
}

func TestSegmentAppendAccountingUnderPressure(t *testing.T) {
	payload := event(t)
	frame, _, err := contracts.EncodeEventJournalFrame(payload, startCursor())
	if err != nil {
		t.Fatal(err)
	}
	for name, limits := range map[string]Limits{
		"bytes":  {MaxBytes: len(frame), MaxFrames: 2},
		"frames": {MaxBytes: contracts.MaxJournalScanBytes, MaxFrames: 1},
	} {
		t.Run(name, func(t *testing.T) {
			dir, _ := testDirectory(t)
			s := create(t, dir, limits)
			first := appendEvent(t, s)
			const workers, attempts = 8, 64
			var wg sync.WaitGroup
			for range workers {
				wg.Go(func() {
					for range attempts {
						if got, err := s.Append(first.End, payload); !errors.Is(err, ErrFull) || got != (Receipt{}) {
							t.Error("capacity refusal failed", err)
							return
						}
						a := s.AppendAccounting()
						if a.Acknowledged != 1 || a.Attempts != 1+a.Full {
							t.Error("inconsistent accounting during concurrent refusals", a)
							return
						}
					}
				})
			}
			wg.Wait()
			want := AppendAccounting{Attempts: 1 + workers*attempts, Acknowledged: 1, Full: workers * attempts}
			if got := s.AppendAccounting(); got != want {
				t.Fatalf("refusal history differs %+v", got)
			}
			if after := snapshot(t, s); after.Receipt != first || !bytes.Equal(after.Data, frame) {
				t.Fatal("capacity pressure changed the acknowledged segment")
			}
		})
	}
}

func TestSegmentAppendAccountingUncertainWrites(t *testing.T) {
	for _, tc := range []struct {
		name        string
		cause       error
		syncFailure bool
	}{
		{"interrupted", unix.EINTR, false},
		{"disk-full", unix.ENOSPC, false},
		{"sync-full", unix.ENOSPC, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, path := testDirectory(t)
			s := create(t, dir, testLimits())
			payload := event(t)
			first := appendEvent(t, s)
			prefix := snapshot(t, s)
			cp, sig, ctx := signed(t, prefix)
			writes := 0
			file := s.file
			s.file = &faultFile{
				segmentFile: file,
				write: func(b []byte) (int, error) {
					writes++
					if tc.syncFailure {
						return file.Write(b)
					}
					return 0, tc.cause
				},
				sync: func() error { return tc.cause },
			}
			got, err := s.Append(first.End, payload)
			if !errors.Is(err, ErrCommitUncertain) || !errors.Is(err, tc.cause) || got != (Receipt{}) {
				t.Fatal("unconfirmed write produced a receipt or lost the error", err)
			}
			if got, err = s.Append(first.End, payload); !errors.Is(err, ErrCommitUncertain) || got != (Receipt{}) {
				t.Fatal("poisoned handle accepted another write", err)
			}
			want := AppendAccounting{Attempts: 3, Acknowledged: 1, Unavailable: 1, Uncertain: 1}
			if a := s.AppendAccounting(); a != want || writes != 1 || s.receipt != first {
				t.Fatal("uncertainty double counted or silently retried", a, writes)
			}
			if err = s.Close(); err != nil {
				t.Fatal(err)
			}
			wantBytes := prefix.Data
			if tc.syncFailure {
				frame, _, err := contracts.EncodeEventJournalFrame(payload, first.End)
				if err != nil {
					t.Fatal(err)
				}
				wantBytes = append(wantBytes, frame...)
			}
			reader, err := OpenSealedSegment(dir, testName, cp, sig, ctx, testLimits())
			if tc.syncFailure {
				if !errors.Is(err, contracts.ErrCheckpointSegment) || reader != nil {
					t.Fatal("unverified extension accepted on reopen", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if err = reader.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(readFile(t, filepath.Join(path, testName)), wantBytes) || s.AppendAccounting() != want {
				t.Fatal("reopen changed evidence or historical accounting")
			}
		})
	}
}

func TestSegmentAppendAccountingBeforeWrite(t *testing.T) {
	dir, _ := testDirectory(t)
	s := create(t, dir, testLimits())
	first := appendEvent(t, s)
	s.file = &faultFile{segmentFile: s.file, read: func([]byte, int64) (int, error) {
		return 0, unix.EINTR
	}}
	if got, err := s.Append(first.End, event(t)); !errors.Is(err, ErrChanged) || !errors.Is(err, unix.EINTR) || got != (Receipt{}) {
		t.Fatal("prefix read failure was not preserved", err)
	}
	want := AppendAccounting{Attempts: 2, Acknowledged: 1, Unavailable: 1}
	if got := s.AppendAccounting(); got != want {
		t.Fatal("pre-write failure counted as a write", got)
	}
}

func TestSegmentAppendAccountingSequenceExhausted(t *testing.T) {
	dir, _ := testDirectory(t)
	end := startCursor()
	end.NextSequence = math.MaxUint64
	s, err := CreateSegment(dir, testName, end, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if got, err := s.Append(end, event(t)); !errors.Is(err, contracts.ErrJournalSequenceLimit) || got != (Receipt{}) {
		t.Fatal("exhausted sequence accepted", err)
	}
	if got := s.AppendAccounting(); got != (AppendAccounting{Attempts: 1, Unavailable: 1}) || len(snapshot(t, s).Data) != 0 {
		t.Fatal("exhausted sequence changed the segment or lost a refusal", got)
	}
}

func TestSegmentAppendAccountingSaturates(t *testing.T) {
	var s Segment
	s.appends = AppendAccounting{Attempts: math.MaxUint64 - 1, Unavailable: math.MaxUint64 - 1}
	for i := range 3 {
		if got, err := s.Append(startCursor(), nil); !errors.Is(err, ErrClosed) || got != (Receipt{}) {
			t.Fatal("closed handle returned a receipt", err)
		}
		want := AppendAccounting{Attempts: math.MaxUint64, Unavailable: math.MaxUint64, Saturated: i > 0}
		if got := s.AppendAccounting(); got != want {
			t.Fatal("counter wrapped or lost saturation", got)
		}
	}
}
