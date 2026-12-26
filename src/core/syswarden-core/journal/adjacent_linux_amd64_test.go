package journal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type adjacentFixture struct {
	source           CustodiedWindow
	backend          *testCustody
	dir              *os.File
	path, anchorPath string
	first, last      RetainedSegment
}

// Publish both windows but leave the second commitment to the test.
func adjacentPublications(t *testing.T) adjacentFixture {
	t.Helper()
	dir, path := testDirectory(t)
	return adjacentPublicationsIn(t, dir, path)
}

func adjacentPublicationsIn(t *testing.T, dir *os.File, path string) adjacentFixture {
	t.Helper()
	a, anchors, anchorPath := anchorFixture(t)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	s := create(t, dir, testLimits())
	appendEvent(t, s)
	appendEvent(t, s)
	first := sealForRotation(t, s, initialAnchor())
	b := &testCustody{state: RestartState{Initial: initialAnchor(), Head: initialAnchor(), Authority: first.Trust.Source.Authority}}
	head, err := CommitCustodiedPublication(b, anchors, dir, first.Name, testLimits())
	if err != nil || head != first.Trust.ExpectedNext {
		t.Fatal("first commitment failed", err)
	}
	next, err := CreateNextSegment(t.Context(), dir, otherName, []RetainedSegment{first}, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	appendEvent(t, next)
	last := sealForRotation(t, next, head)
	return adjacentFixture{CustodiedWindow{Custody: b, AnchorDirectory: anchors}, b, dir, path, anchorPath, first, last}
}

func (f adjacentFixture) commit(t *testing.T) {
	t.Helper()
	head, err := CommitCustodiedPublication(f.backend, f.source.AnchorDirectory, f.dir, f.last.Name, testLimits())
	if err != nil || head != f.last.Trust.ExpectedNext {
		t.Fatal("second commitment failed", err)
	}
}

func (f adjacentFixture) refuse(t *testing.T, want error) {
	t.Helper()
	result, err := f.source.ReadAdjacentWindows(f.dir, f.first, f.last)
	if err == nil || want != nil && !errors.Is(err, want) || !reflect.DeepEqual(result, [2]PublishedWindow{}) {
		t.Fatal("disputed publication released a partial window or the wrong failure", err)
	}
}

func (f adjacentFixture) verify(t *testing.T) {
	t.Helper()
	closes := f.backend.closes
	got, err := f.source.ReadAdjacentWindows(f.dir, f.first, f.last)
	if err != nil || f.backend.closes != closes+1 {
		t.Fatal("pair unavailable under a single lease", err)
	}
	for i, entry := range []RetainedSegment{f.first, f.last} {
		want, err := ReadPublishedWindow(f.dir, entry.Name, entry.Trust)
		if err != nil || !reflect.DeepEqual(got[i], want) {
			t.Fatal("verified pair differs from private originals", err)
		}
	}
}

func TestCustodiedPairRequiresReviewedRecovery(t *testing.T) {
	f := adjacentPublications(t)
	f.refuse(t, ErrCustodyState)
	b, anchors := f.backend, f.source.AnchorDirectory
	b.fault = "finish-before"
	if _, err := CommitCustodiedPublication(b, anchors, f.dir, f.last.Name, testLimits()); !errors.Is(err, ErrCommitUncertain) {
		t.Fatal("missing simulated interruption", err)
	}
	b.fault = ""
	dirs := []string{f.anchorPath, f.path}
	before := adversarialSnapshot(t, dirs)
	f.refuse(t, ErrCustodyPending)
	plan, err := PlanCustodiedRecovery(b, anchors, f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ApplyCustodiedRecovery(b, anchors, f.dir, plan.SHA256); !errors.Is(err, ErrRecoveryApproval) {
		t.Fatal("digest alone authorized recovery", err)
	}
	f.refuse(t, ErrCustodyPending)
	b.approved = plan.SHA256
	if head, err := ApplyCustodiedRecovery(b, anchors, f.dir, plan.SHA256); err != nil || head != f.last.Trust.ExpectedNext {
		t.Fatal("approved recovery failed", err)
	}
	f.verify(t)
	requireAdversarialSnapshot(t, before, dirs)

	// A later empty checkpoint makes this pair historical even though
	// the final event cursor is still identical.
	next, err := CreateNextSegment(t.Context(), f.dir, thirdSegment, []RetainedSegment{f.first, f.last}, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	latest := sealForRotation(t, next, f.last.Trust.ExpectedNext)
	if _, err := CommitCustodiedPublication(b, anchors, f.dir, latest.Name, testLimits()); err != nil {
		t.Fatal(err)
	}
	f.refuse(t, ErrCustodyState)
	f.first, f.last = f.last, latest
	f.verify(t)
	f.first.Trust.Source.Anchor.PreviousSHA256 = initialAnchor().PreviousSHA256
	f.refuse(t, ErrAnchorConflict)
}

func TestCustodiedPairRejectsIdenticalFileSubstitution(t *testing.T) {
	for _, stage := range []string{"acquire", "close"} {
		for _, name := range []string{testName, testName + ".checkpoint", otherName, otherName + ".checkpoint"} {
			t.Run(stage+"/"+name, func(t *testing.T) {
				f := adjacentPublications(t)
				f.commit(t)
				root, err := os.OpenRoot(f.path)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = root.Close() }()
				data := readFile(t, filepath.Join(f.path, name))
				dirs := []string{f.anchorPath, f.path}
				var changed map[string]adversarialFileState
				f.backend.hook = func(at string) {
					if at != stage {
						return
					}
					f.backend.hook = nil
					if err := root.Rename(name, "retained"); err != nil {
						t.Fatal(err)
					}
					if err := root.WriteFile(name, data, 0600); err != nil {
						t.Fatal(err)
					}
					changed = adversarialSnapshot(t, dirs)
				}
				f.refuse(t, ErrUnsafeStorage)
				if changed == nil || !bytes.Equal(data, readFile(t, filepath.Join(f.path, "retained"))) {
					t.Fatal("original not retained")
				}
				f.verify(t)
				requireAdversarialSnapshot(t, changed, dirs)
			})
		}
	}
}

func TestCustodiedPairPreservesCeilingsAndAuthority(t *testing.T) {
	f := adjacentPublications(t)
	f.commit(t)
	dirs := []string{f.anchorPath, f.path}
	before := adversarialSnapshot(t, dirs)
	bad := f
	bad.first.Trust.MaxFrames = 1
	bad.refuse(t, nil)
	bad = f
	bad.last.Trust.MaxBytes = 1
	bad.refuse(t, nil)
	bad = f
	bad.first.Trust.Source.Authority.PublicKey = bytes.Clone(f.first.Trust.Source.Authority.PublicKey)
	f.backend.hook = func(at string) {
		if at == "close" {
			bad.first.Trust.Source.Authority.PublicKey[0] ^= 1
		}
	}
	bad.refuse(t, ErrCustodyState)
	f.backend.hook = nil
	f.backend.fault = "close"
	f.refuse(t, ErrCommitUncertain)
	f.backend.fault = ""
	f.verify(t)
	requireAdversarialSnapshot(t, before, dirs)
}
