package journal

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	contracts "syswarden-core/contracts/v5"
)

func TestBoundWindowReceiptAndOwnership(t *testing.T) {
	for _, count := range []int{0, 3} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			dir, _ := testDirectory(t)
			snap, trust := exportSource(t, dir, count)
			checkpoint, signature, _ := signed(t, snap)
			receipt, err := ExportPublishedSegment(dir, testName, trust)
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("%x", sha256.Sum256(receipt))
			if count > 0 {
				trust.MaxBytes, trust.MaxFrames = len(snap.Data), count
			}
			for range 2 {
				window, digest, err := ReadBoundWindow(dir, testName, trust)
				if err != nil || digest != want || !bytes.Equal(window.Data, snap.Data) ||
					!bytes.Equal(window.Checkpoint, checkpoint) || !bytes.Equal(window.Signature, signature) {
					t.Fatal("bound read changed the signed publication or receipt digest", err)
				}
				if err = contracts.VerifyJournalExport(receipt, window.Data, window.Checkpoint, window.Signature, trust); err != nil {
					t.Fatal("receipt did not verify against the bound window", err)
				}
				clear(window.Data)
				clear(window.Checkpoint)
				clear(window.Signature)
			}
		})
	}
}

func requireBoundWindowFailure(t *testing.T, dir *os.File, trust contracts.JournalExportContext, want error) {
	t.Helper()
	window, digest, err := ReadBoundWindow(dir, testName, trust)
	if !errors.Is(err, want) || digest != "" || window.Data != nil || window.Checkpoint != nil || window.Signature != nil {
		t.Fatal("bound read returned partial evidence or an unexpected error", err)
	}
}

func TestBoundWindowAnchorsAndBudgets(t *testing.T) {
	dir, _ := testDirectory(t)
	snap, trust := exportSource(t, dir, 2)
	changed := trust
	changed.Source.Anchor.NextSequence++
	requireBoundWindowFailure(t, dir, changed, contracts.ErrCheckpointNotAuthorized)
	changed = trust
	changed.Source.Authority.FirstSequence++
	requireBoundWindowFailure(t, dir, changed, contracts.ErrCheckpointNotAuthorized)
	changed = trust
	changed.ExpectedNext.PreviousSHA256 = trust.Source.Anchor.PreviousSHA256
	requireBoundWindowFailure(t, dir, changed, contracts.ErrJournalExportAnchor)
	changed = trust
	changed.ExpectedNext.Cursor.NextSequence++
	requireBoundWindowFailure(t, dir, changed, contracts.ErrJournalExportAnchor)
	changed = trust
	changed.MaxBytes = len(snap.Data) - 1
	requireBoundWindowFailure(t, dir, changed, ErrUnsafeStorage)
	changed = trust
	changed.MaxFrames = 1
	requireBoundWindowFailure(t, dir, changed, contracts.ErrJournalEndMismatch)
}

func TestBoundWindowRejectsPendingOrTamperedPublication(t *testing.T) {
	pending, final := checkpointNames(testName)
	for _, tc := range []struct {
		name, file string
		want       error
	}{
		{"pending", pending, ErrCheckpointCollision},
		{"segment", testName, contracts.ErrJournalEndMismatch},
		{"signature", final, contracts.ErrCheckpointSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, path := testDirectory(t)
			_, trust := exportSource(t, dir, 2)
			target := filepath.Join(path, tc.file)
			var data []byte
			if tc.file == pending {
				data = readFile(t, filepath.Join(path, final))
			} else {
				data = readFile(t, target)
				data[len(data)-1] ^= 1
			}
			if err := os.WriteFile(target, data, 0600); err != nil {
				t.Fatal(err)
			}
			requireBoundWindowFailure(t, dir, trust, tc.want)
			if !bytes.Equal(data, readFile(t, target)) {
				t.Fatal("failed bound read changed retained evidence")
			}
		})
	}
}

func TestBoundWindowLockAndReopen(t *testing.T) {
	dir, _ := testDirectory(t)
	_, trust := exportSource(t, dir, 1)
	locked, err := OpenPublishedSegment(dir, testName, trust.Source, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	requireBoundWindowFailure(t, dir, trust, ErrLocked)
	if err = locked.Close(); err != nil {
		t.Fatal(err)
	}
	if _, digest, err := ReadBoundWindow(dir, testName, trust); err != nil || digest == "" {
		t.Fatal("bound read failed after lock release", err)
	}
}
