package journal

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCustodiedRotationRecoversBeforeOpeningSuccessor(t *testing.T) {
	f := adjacentPublications(t)
	history := []RetainedSegment{f.first, f.last}
	b := f.backend
	rotate := func(ctx context.Context) (*Segment, error) {
		return f.source.CreateNextSegment(ctx, f.dir, thirdSegment, history, testLimits())
	}
	refuse := func(ctx context.Context, want error) {
		t.Helper()
		dirs := []string{f.anchorPath, f.path}
		before := adversarialSnapshot(t, dirs)
		if writer, err := rotate(ctx); writer != nil || !errors.Is(err, want) {
			t.Fatal("unexpected successor or refusal", err)
		}
		requireAdversarialSnapshot(t, before, dirs)
	}
	refuse(t.Context(), ErrCustodyState)
	b.fault = "finish-before"
	anchors := f.source.AnchorDirectory
	if _, err := CommitCustodiedPublication(b, anchors, f.dir, f.last.Name, testLimits()); !errors.Is(err, ErrCommitUncertain) {
		t.Fatal("missing simulated interruption", err)
	}
	b.fault = ""
	refuse(t.Context(), ErrCustodyPending)
	plan, err := PlanCustodiedRecovery(b, anchors, f.dir)
	if err != nil {
		t.Fatal(err)
	}
	b.approved = plan.SHA256
	if head, err := ApplyCustodiedRecovery(b, anchors, f.dir, b.approved); err != nil || head != f.last.Trust.ExpectedNext {
		t.Fatal("independent recovery failed", err)
	}
	history[0].Trust.Source.Anchor.PreviousSHA256 = f.last.Trust.ExpectedNext.PreviousSHA256
	refuse(t.Context(), ErrAnchorConflict)
	history[0] = f.first
	history[1].Trust.Source.Authority.LastSequence = 2
	b.state.Authority.LastSequence = 2
	refuse(t.Context(), ErrCustodyState)
	b.state.Authority = f.last.Trust.Source.Authority
	history[1] = f.last
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	refuse(ctx, context.Canceled)
	lookup := b.loads + 2
	b.hook = func(stage string) {
		if stage == "state" && b.loads == lookup {
			history[0].Trust.MaxBytes--
		}
	}
	refuse(t.Context(), ErrRotationHistory)
	if history[0].Trust.MaxBytes == f.first.Trust.MaxBytes {
		t.Fatal("missed the final state lookup")
	}
	b.hook = nil
	history[0] = f.first
	writer, err := rotate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	if err = writer.VerifyWriter(f.last.Trust.ExpectedNext.Cursor); err != nil {
		t.Fatal("successor lost the committed position", err)
	}
	appendEvent(t, writer)
	next := sealForRotation(t, writer, f.last.Trust.ExpectedNext)
	if head, err := CommitCustodiedPublication(b, anchors, f.dir, thirdSegment, testLimits()); err != nil || head != next.Trust.ExpectedNext {
		t.Fatal("successor could not be committed", err)
	}
	f.first, f.last = f.last, next
	f.verify(t)
}

func TestCustodiedRotationWithholdsWriterOnLateChange(t *testing.T) {
	for _, change := range []string{"close", "cancel", "old segment", "old checkpoint", "successor"} {
		t.Run(change, func(t *testing.T) {
			f := adjacentPublications(t)
			f.commit(t)
			history := []RetainedSegment{f.first, f.last}
			root, err := os.OpenRoot(f.path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			dirs := []string{f.path, f.anchorPath}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var before map[string]adversarialFileState
			f.backend.hook = func(stage string) {
				if stage != "close" {
					return
				}
				name := f.first.Name
				switch change {
				case "cancel":
					cancel()
				case "close":
					f.backend.fault = stage
				case "old checkpoint":
					name += ".checkpoint"
				case "successor":
					name = thirdSegment
				}
				if change != "close" && change != "cancel" {
					data := readFile(t, filepath.Join(f.path, name))
					if err := root.Rename(name, "retained"); err != nil {
						t.Fatal(err)
					}
					if err := root.WriteFile(name, data, 0600); err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(data, readFile(t, filepath.Join(f.path, "retained"))) {
						t.Fatal("displaced bytes changed")
					}
				}
				before = adversarialSnapshot(t, dirs)
			}
			writer, err := f.source.CreateNextSegment(ctx, f.dir, thirdSegment, history, testLimits())
			if writer != nil || !errors.Is(err, ErrCommitUncertain) || before == nil || f.backend.state.Head != f.last.Trust.ExpectedNext {
				t.Fatal("late failure returned a writer or advanced custody", err)
			}
			if change == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost", err)
			}
			if st, err := root.Stat(thirdSegment); err != nil || st.Size() != 0 {
				t.Fatal("uncertain empty successor was lost", err)
			}
			f.backend.hook, f.backend.fault = nil, ""
			f.verify(t)
			requireAdversarialSnapshot(t, before, dirs)
		})
	}
}

func TestRotationRechecksSignedHistoryAfterReview(t *testing.T) {
	f := adjacentPublications(t)
	f.commit(t)
	history := []RetainedSegment{f.first, f.last}
	dirs := []string{f.anchorPath, f.path}
	before := adversarialSnapshot(t, dirs)
	if writer, err := f.source.CreateReviewedNextSegment(t.Context(), f.dir, thirdSegment, history, testLimits(), nil); writer != nil || !errors.Is(err, ErrInvalidOptions) {
		t.Fatal("rotation accepted missing review authority", err)
	}
	// Keep the observed metadata identical while disputing the signed
	// interval supplied to the final pass, one publication at a time.
	files, err := observeSuffix(f.dir, history)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := openDirectory(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range history {
		bad, err := CopyRetainedHistory(history)
		if err != nil {
			t.Fatal(err)
		}
		bad[i].Trust.Source.Authority.PublicKey[0] ^= 1
		if err := recheckRotation(t.Context(), dir, bad, files); !errors.Is(err, ErrChanged) {
			t.Fatal("identical metadata concealed disputed signing authority", err)
		}
	}
	if err := errors.Join(recheckRotation(t.Context(), dir, history, files), dir.Close()); err != nil {
		t.Fatal(err)
	}
	requireAdversarialSnapshot(t, before, dirs)

	closes := f.backend.closes
	root, err := os.OpenRoot(f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	var disputed []byte
	review := func() error {
		if f.backend.closes != closes+1 {
			t.Fatal("review ran before custody closed")
		}
		if lock, err := openDirectory(f.dir); !errors.Is(err, ErrLocked) || lock != nil {
			t.Fatal("handoff dropped the private directory lock", err)
		}
		disputed = readFile(t, filepath.Join(f.path, f.first.Name))
		disputed[len(disputed)-1] ^= 1
		return root.WriteFile(f.first.Name, disputed, 0600)
	}
	writer, err := f.source.CreateReviewedNextSegment(t.Context(), f.dir, thirdSegment, history, testLimits(), review)
	if writer != nil || !errors.Is(err, ErrCommitUncertain) || !errors.Is(err, ErrChanged) ||
		len(disputed) == 0 || f.backend.state.Head != f.last.Trust.ExpectedNext {
		t.Fatal("late change released a writer or advanced custody", err)
	}
	if got, err := root.ReadFile(f.first.Name); err != nil || !bytes.Equal(got, disputed) {
		t.Fatal("disputed predecessor changed during refusal", err)
	}
	if got, err := root.ReadFile(thirdSegment); err != nil || len(got) != 0 {
		t.Fatal("uncertain empty successor was lost", err)
	}
}
