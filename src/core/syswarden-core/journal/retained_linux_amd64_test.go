package journal

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"

	contracts "syswarden-core/contracts/v5"
)

func verifyRetainedWindows(t *testing.T, source CustodiedWindow, dir *os.File, history []RetainedSegment) {
	t.Helper()
	got, err := source.ReadRetainedWindows(dir, history)
	if err != nil || len(got) != len(history) {
		t.Fatal("incomplete committed history", err)
	}
	for i, entry := range history {
		want, err := ReadPublishedWindow(dir, entry.Name, entry.Trust)
		if err != nil || !reflect.DeepEqual(got[i], want) {
			t.Fatal("retained publication lost its original evidence", err)
		}
	}
}

func TestRetainedWindowsReopenAfterInterruptedCommit(t *testing.T) {
	a, anchors, anchorPath := anchorFixture(t)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	dir, path := testDirectory(t)
	backend, custody, _ := localCustodyFixture(t, nil)
	reopen := func(auth CustodyRecoveryAuthorizer) CustodiedWindow {
		t.Helper()
		if err := backend.Close(); err != nil {
			t.Fatal(err)
		}
		next, err := OpenLocalCustody(custody, testEnrollment(), auth)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = next.Close() })
		backend = next
		return CustodiedWindow{Custody: backend, AnchorDirectory: anchors}
	}
	head := initialAnchor()
	var history []RetainedSegment
	for _, name := range []string{testName, otherName, thirdSegment} {
		s, err := CreateSegment(dir, name, head.Cursor, testLimits())
		if err != nil {
			t.Fatal(err)
		}
		if name != otherName {
			appendEvent(t, s)
		}
		entry := sealForRotation(t, s, head)
		entry.Trust.Source.Authority = testEnrollment().Authority
		history = append(history, entry)
		if name == thirdSegment {
			break
		}
		head, err = CommitCustodiedPublication(backend, anchors, dir, name, testLimits())
		if err != nil || head != entry.Trust.ExpectedNext {
			t.Fatal("prior commitment failed", err)
		}
	}
	if _, err := CommitCustodiedPublication(stopBeforeFinish{backend}, anchors, dir, thirdSegment, testLimits()); !errors.Is(err, ErrCommitUncertain) {
		t.Fatal("missing simulated interruption", err)
	}
	before := adversarialSnapshot(t, []string{path, anchorPath})
	auth := &testRecoveryAuthorizer{decision: recoveryDigest([]byte("reviewed decision"))}
	source := reopen(auth)
	if result, err := source.ReadRetainedWindows(dir, history); result != nil || !errors.Is(err, ErrCustodyPending) {
		t.Fatal("unresolved intent released a prefix", err)
	}
	plan, err := PlanCustodiedRecovery(backend, anchors, dir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := ApplyCustodiedRecovery(backend, anchors, dir, plan.SHA256)
	if err != nil || next != history[2].Trust.ExpectedNext || auth.calls != 1 || auth.request.PlanSHA256 != plan.SHA256 {
		t.Fatal("recovery missed the approved commitment", err)
	}
	source = reopen(nil)
	verifyRetainedWindows(t, source, dir, history)
	verifyRetainedWindows(t, source, dir, history[1:])
	// The middle publication is empty. Its checkpoint still advances.
	for _, bad := range [][]RetainedSegment{history[:2], {history[0], history[2]}, {history[0], history[0], history[2]}} {
		if result, err := source.ReadRetainedWindows(dir, bad); result != nil || err == nil {
			t.Fatal("accepted a stale, incomplete or duplicated suffix")
		}
	}
	requireAdversarialSnapshot(t, before, []string{path, anchorPath})
}

func TestRetainedWindowsEnforceLimitsAndStableInputs(t *testing.T) {
	f := adjacentPublications(t)
	f.commit(t)
	history := []RetainedSegment{f.first, f.last}
	s, err := f.source.CreateNextSegment(t.Context(), f.dir, thirdSegment, history, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	appendEvent(t, s)
	entry := sealForRotation(t, s, f.last.Trust.ExpectedNext)
	if _, err := CommitCustodiedPublication(f.backend, f.source.AnchorDirectory, f.dir, entry.Name, testLimits()); err != nil {
		t.Fatal(err)
	}
	history = append(history, entry)
	refuse := func(entries []RetainedSegment, want error) {
		t.Helper()
		if out, err := f.source.ReadRetainedWindows(f.dir, entries); out != nil || !errors.Is(err, want) {
			t.Fatal("disputed history released a partial read or the wrong failure", err)
		}
	}
	// A matching cursor and counter cannot compensate for a different
	// predecessor. Check both boundaries and a suffix with its own start.
	for i := 1; i < len(history); i++ {
		broken := slices.Clone(history)
		broken[i].Trust.Source.Anchor.PreviousSHA256 = entry.Trust.ExpectedNext.PreviousSHA256
		refuse(broken, ErrInvalidOptions)
	}
	if files, err := observeSuffix(f.dir, history[1:]); err != nil || len(files) != 2 {
		t.Fatal("valid suffix did not retain both publications", err)
	}
	bad := slices.Clone(history)
	// Each advertised interval fits its own limits. Together they exceed
	// the pair budget by one frame, before any private payload is opened.
	for i := range bad {
		if i > 0 {
			bad[i].Trust.Source.Anchor = bad[i-1].Trust.ExpectedNext
		}
		frames := uint64(contracts.MaxJournalScanFrames)
		if i == 2 {
			frames = 1
		}
		bad[i].Trust.MaxFrames = contracts.MaxJournalScanFrames
		bad[i].Trust.ExpectedNext.Cursor.NextSequence = bad[i].Trust.Source.Anchor.Cursor.NextSequence + frames
	}
	refuse(bad, ErrFull)
	bad = slices.Clone(history)
	bad[1].Trust.MaxBytes = 1
	refuse(bad, ErrUnsafeStorage)
	bad = slices.Clone(history)
	bad[0].Trust.Source.Anchor.PreviousSHA256 = entry.Trust.ExpectedNext.PreviousSHA256
	refuse(bad, ErrAnchorConflict)
	bad = slices.Clone(history)
	f.backend.hook = func(at string) {
		if at == "close" {
			bad[1].Trust.MaxFrames--
		}
	}
	refuse(bad, ErrCustodyState)
	f.backend.hook = nil
	verifyRetainedWindows(t, f.source, f.dir, history)
}

func TestRetainedWindowsRecheckEarlierBytesAfterLookup(t *testing.T) {
	for _, name := range []string{testName, otherName + ".checkpoint"} {
		t.Run(name, func(t *testing.T) {
			f, root, _ := probeHistoryFixture(t)
			lookup := f.backend.loads + 2
			var changed []byte
			target := reviewedDirectory + "/" + name
			f.backend.hook = func(at string) {
				if at != "state" || f.backend.loads != lookup {
					return
				}
				var err error
				changed, err = root.ReadFile(target)
				if err != nil {
					t.Fatal(err)
				}
				changed[len(changed)-1] ^= 1
				if err = root.WriteFile(target, changed, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := f.source.ReadRetainedWindows(f.dir, f.history); got != nil || err == nil {
				t.Fatal("late overwrite released a verified suffix")
			}
			if data, err := root.ReadFile(target); err != nil || changed == nil || !slices.Equal(data, changed) {
				t.Fatal("changed evidence was lost", err)
			}
		})
	}
}

func TestCustodiedReadsCheckEachBudgetBeforeAcquisition(t *testing.T) {
	f := adjacentPublications(t)
	f.commit(t)
	history := []RetainedSegment{f.first, f.last}
	dirs := []string{f.anchorPath, f.path}
	before := adversarialSnapshot(t, dirs)
	for i, entry := range history {
		window, err := ReadPublishedWindow(f.dir, entry.Name, entry.Trust)
		if err != nil {
			t.Fatal(err)
		}
		history[i].Trust.MaxBytes = len(window.Data)
	}
	history[0].Trust.MaxFrames, history[1].Trust.MaxFrames = 2, 1
	f.backend.hook = func(string) { t.Fatal("an individual budget failure reached custody") }
	for i := range history {
		for _, kind := range []string{"bytes", "frames"} {
			bad := slices.Clone(history)
			want := ErrUnsafeStorage
			switch kind {
			case "bytes":
				bad[i].Trust.MaxBytes--
			case "frames":
				want = ErrFull
				if i == 0 {
					bad[i].Trust.MaxFrames--
				} else {
					bad[i].Trust.ExpectedNext.Cursor.NextSequence++
				}
			}
			if got, err := f.source.ReadRetainedWindows(f.dir, bad); got != nil || !errors.Is(err, want) {
				t.Fatal("over-budget interval released evidence or returned an unexpected error", err)
			}
			got, pin, err := f.source.ReadBoundWindow(f.dir, bad[i].Name, bad[i].Trust)
			if !errors.Is(err, want) || pin != "" || !reflect.DeepEqual(got, PublishedWindow{}) {
				t.Fatal("over-budget single read released evidence or returned an unexpected error", err)
			}
		}
	}
	f.backend.hook = nil
	verifyRetainedWindows(t, f.source, f.dir, history)
	if _, pin, err := f.source.ReadBoundWindow(f.dir, f.last.Name, history[1].Trust); err != nil || pin == "" {
		t.Fatal("exact limits blocked the latest receipt", err)
	}
	requireAdversarialSnapshot(t, before, dirs)

	// A separate synthetic publication exceeds only the checkpoint
	// ceiling. Leave both signed originals in place.
	root, err := os.OpenRoot(f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	_, checkpoint := checkpointNames(thirdSegment)
	if err := root.WriteFile(thirdSegment, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(checkpoint, make([]byte, maxCheckpointBundleBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	bad := []RetainedSegment{f.first, {Name: thirdSegment, Trust: f.last.Trust}}
	f.backend.hook = func(string) { t.Fatal("oversized checkpoint reached custody") }
	if got, err := f.source.ReadRetainedWindows(f.dir, bad); got != nil || !errors.Is(err, ErrUnsafeStorage) {
		t.Fatal("oversized checkpoint released a retained interval", err)
	}
	got, pin, err := f.source.ReadBoundWindow(f.dir, thirdSegment, f.last.Trust)
	if !errors.Is(err, ErrUnsafeStorage) || pin != "" || !reflect.DeepEqual(got, PublishedWindow{}) {
		t.Fatal("oversized checkpoint released a window or receipt", err)
	}
}

func TestRetainedWindowsRejectAggregateBytesBeforeAcquisition(t *testing.T) {
	f, root, _ := probeHistoryFixture(t)
	for i, entry := range f.history {
		file, err := root.OpenFile(reviewedDirectory+"/"+entry.Name, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		size := int64(contracts.MaxJournalScanBytes)
		if i == 2 {
			size = 1
		}
		if err = errors.Join(file.Truncate(size), file.Close()); err != nil {
			t.Fatal(err)
		}
		f.history[i].Trust.MaxBytes = contracts.MaxJournalScanBytes
	}
	f.backend.hook = func(string) { t.Fatal("over-budget review reached custody") }
	if got, err := f.source.ReadRetainedWindows(f.dir, f.history); got != nil || !errors.Is(err, ErrFull) {
		t.Fatal("aggregate byte ceiling ignored", err)
	}
}

func TestRetainedWindowsRecheckAfterCustodyClose(t *testing.T) {
	f, _, _ := probeHistoryFixture(t)
	dirs := []string{f.anchorPath, f.path}
	before := adversarialSnapshot(t, dirs)
	for _, latest := range []bool{false, true} {
		var competing *os.File
		f.backend.hook = func(at string) {
			if at == "close" {
				var err error
				competing, err = openDirectory(f.dir)
				if err != nil {
					t.Fatal("could not exercise the unlocked close interval", err)
				}
			}
		}
		if latest {
			last := f.history[len(f.history)-1]
			window, digest, err := f.source.ReadBoundWindow(f.dir, last.Name, last.Trust)
			if !errors.Is(err, ErrLocked) || digest != "" || !reflect.DeepEqual(window, PublishedWindow{}) {
				t.Fatal("competing reader released the latest publication", err)
			}
		} else if out, err := f.source.ReadRetainedWindows(f.dir, f.history); !errors.Is(err, ErrLocked) || out != nil {
			t.Fatal("competing reader released the retained interval", err)
		}
		f.backend.hook = nil
		if competing == nil || competing.Close() != nil {
			t.Fatal("missing or failed competing lock")
		}
	}

	// Keep every metadata observation identical. Dispute only the bytes
	// expected by the final pass, including the last checkpoint signature.
	files, err := observeSuffix(f.dir, f.history)
	if err != nil {
		t.Fatal(err)
	}
	windows, err := f.source.ReadRetainedWindows(f.dir, f.history)
	if err != nil {
		t.Fatal(err)
	}
	read := retainedRead{history: f.history, files: files, windows: windows}
	for _, window := range windows {
		for _, data := range [][]byte{window.Data, window.Signature} {
			data[0] ^= 1
			if err := read.recheckClosed(f.dir); !errors.Is(err, ErrChanged) {
				t.Fatal("identical metadata concealed disputed bytes", err)
			}
			data[0] ^= 1
		}
	}
	verifyRetainedWindows(t, f.source, f.dir, f.history)
	requireAdversarialSnapshot(t, before, dirs)
}
