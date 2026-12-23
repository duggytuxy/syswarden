package journal

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	contracts "syswarden-core/contracts/v5"
)

const thirdSegment = "segment-2123456789abcdef0123456789abcdef.swj"

func sealForRotation(t *testing.T, s *Segment, prior contracts.JournalCheckpointAnchor) RetainedSegment {
	t.Helper()
	raw, _, ctx := signed(t, freeze(t, s))
	c, err := contracts.DecodeJournalCheckpoint(raw)
	if err != nil {
		t.Fatal(err)
	}
	ctx.Anchor = prior
	ctx.Authority.LastSequence = rotationSegments
	c.Sequence = strconv.FormatUint(prior.NextSequence, 10)
	c.PreviousCheckpointSHA256 = prior.PreviousSHA256
	c.CheckpointID = "synthetic." + c.Sequence
	data, err := contracts.EncodeJournalCheckpoint(c)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := contracts.JournalCheckpointSigningMessage(c)
	if err != nil {
		t.Fatal(err)
	}
	// The same public, deterministic synthetic key as the other storage tests.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	pub, err := s.PublishCheckpoint(data, ed25519.Sign(key, msg), ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	return RetainedSegment{Name: pub.SegmentName, Trust: contracts.JournalExportContext{
		Source: ctx, ExpectedNext: pub.Next, MaxBytes: testLimits().MaxBytes, MaxFrames: testLimits().MaxFrames,
	}}
}

func TestJournalRotationBoundToCommittedHistory(t *testing.T) {
	anchors, _, _ := anchorFixture(t)
	dir, _ := testDirectory(t)
	s := create(t, dir, testLimits())
	appendEvent(t, s)
	first := sealForRotation(t, s, initialAnchor())
	committed, err := anchors.CommitPublished(initialAnchor(), dir, first.Name, first.Trust.Source.Authority, testLimits())
	if err != nil || committed != first.Trust.ExpectedNext {
		t.Fatal("first publication did not commit", err)
	}
	first.Trust.ExpectedNext = committed
	history := []RetainedSegment{first}
	next, err := CreateNextSegment(t.Context(), dir, otherName, history, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = next.Close() }()
	if concurrent, err := CreateNextSegment(t.Context(), dir, thirdSegment, history, testLimits()); concurrent != nil || !errors.Is(err, ErrLocked) {
		t.Fatal("rotation lost the directory lock", err)
	}
	if _, err = next.Append(initialAnchor().Cursor, event(t)); !errors.Is(err, ErrConflict) {
		t.Fatal("predecessor cursor was accepted", err)
	}
	if _, err = next.Append(committed.Cursor, event(t)); err != nil {
		t.Fatal(err)
	}
	// The signer and cursor match, but this statement starts from another
	// predecessor. Refusal must happen before any checkpoint is written.
	badCP, badSig, fork := signed(t, freeze(t, next))
	if _, _, err := contracts.VerifyJournalCheckpoint(badCP, badSig, fork); err != nil {
		t.Fatal("invalid alternate predecessor fixture", err)
	}
	if fork.Anchor.Cursor != committed.Cursor || fork.Anchor == committed {
		t.Fatal("alternate predecessor did not retain the same cursor")
	}
	if got, err := next.PublishCheckpoint(badCP, badSig, fork); !errors.Is(err, contracts.ErrCheckpointNotAuthorized) || got != (Publication{}) {
		t.Fatal("publication switched the approved rotation lineage", err)
	}
	second := sealForRotation(t, next, committed)
	head, err := anchors.CommitPublished(committed, dir, second.Name, second.Trust.Source.Authority, testLimits())
	if err != nil || head != second.Trust.ExpectedNext {
		t.Fatal("second publication did not commit", err)
	}
	second.Trust.ExpectedNext = head
	for _, entry := range []RetainedSegment{first, second} {
		if _, err = ExportPublishedSegment(dir, entry.Name, entry.Trust); err != nil {
			t.Fatal("could not export retained publication", err)
		}
	}
	for i, bad := range [][]RetainedSegment{nil, {first}, {second}, {second, first}, {first, first}} {
		if candidate, err := CreateNextSegment(t.Context(), dir, thirdSegment, bad, testLimits()); candidate != nil || err == nil {
			t.Fatalf("invalid interval %d authorized rotation", i)
		}
	}
	third, err := CreateNextSegment(t.Context(), dir, thirdSegment, []RetainedSegment{first, second}, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = third.Close() }()
	if got := snapshot(t, third); got.Start != head.Cursor || got.End != head.Cursor || len(got.Data) != 0 {
		t.Fatal("successor does not start at the committed cursor")
	}
}

func TestJournalRotationDoesNotEvict(t *testing.T) {
	dir, path := testDirectory(t)
	var history []RetainedSegment
	prior := initialAnchor()
	for i := range rotationSegments {
		name := fmt.Sprintf("segment-%032x.swj", i)
		s, err := CreateSegment(dir, name, prior.Cursor, testLimits())
		if err != nil {
			t.Fatal(err)
		}
		appendEvent(t, s)
		entry := sealForRotation(t, s, prior)
		history = append(history, entry)
		prior = entry.Trust.ExpectedNext
	}
	before := readFile(t, filepath.Join(path, history[0].Name))
	if s, err := CreateNextSegment(t.Context(), dir, otherName, history, testLimits()); s != nil || !errors.Is(err, ErrFull) {
		t.Fatal("rotation failed to enforce the segment ceiling", err)
	}
	if _, err := os.Lstat(filepath.Join(path, otherName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created a successor despite capacity pressure", err)
	}
	if !bytes.Equal(before, readFile(t, filepath.Join(path, history[0].Name))) {
		t.Fatal("oldest segment was evicted")
	}
	for _, entry := range history {
		if _, err := ExportPublishedSegment(dir, entry.Name, entry.Trust); err != nil {
			t.Fatal("pressure changed authenticated evidence", err)
		}
	}
}

func TestJournalRotationRejectsUntrustedState(t *testing.T) {
	for _, kind := range []string{"cancelled", "stale", "foreign", "substitution", "extra", "name", "pending"} {
		t.Run(kind, func(t *testing.T) {
			dir, path := testDirectory(t)
			_, trust := exportSource(t, dir, 1)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			name := testName
			pending, final := checkpointNames(testName)
			var err error
			switch kind {
			case "cancelled":
				cancel()
			case "stale":
				trust.ExpectedNext = trust.Source.Anchor
			case "foreign":
				trust.Source.Authority.Identity.NodeID = "other"
			case "substitution":
				cp := filepath.Join(path, final)
				b := readFile(t, cp)
				b[len(b)-1] ^= 1
				err = os.WriteFile(cp, b, 0600)
			case "extra":
				err = os.WriteFile(filepath.Join(path, thirdSegment), nil, 0600)
			case "name":
				name = "../" + testName
			case "pending":
				err = os.WriteFile(filepath.Join(path, pending), nil, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			history := []RetainedSegment{{Name: name, Trust: trust}}
			if s, err := CreateNextSegment(ctx, dir, otherName, history, testLimits()); err == nil || s != nil {
				t.Fatal("untrusted rotation accepted")
			}
			if _, err := os.Lstat(filepath.Join(path, otherName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed rotation created a successor", err)
			}
		})
	}
}

func TestJournalRotationProcessHelper(t *testing.T) {
	if os.Getenv("SYSWARDEN_ROTATION_TEST_CHILD") != "1" {
		return
	}
	dir := os.NewFile(3, "synthetic-rotation-directory")
	if dir == nil {
		t.Fatal("missing test descriptor")
	}
	_, trust := exportSource(t, dir, 1)
	next, err := CreateNextSegment(t.Context(), dir, otherName, []RetainedSegment{{Name: testName, Trust: trust}}, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	appendEvent(t, next)
	// Interrupt after acknowledgement, before the next checkpoint or Close.
	os.Exit(0)
}

func TestJournalRotationInterruptedAfterAppend(t *testing.T) {
	dir, path := testDirectory(t)
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestJournalRotationProcessHelper$")
	cmd.Env = append(os.Environ(), "SYSWARDEN_ROTATION_TEST_CHILD=1")
	cmd.ExtraFiles = []*os.File{dir}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("rotation child failed: %v %s", err, out)
	}
	// Derive the expected bytes from the original synthetic input.
	first, end, err := contracts.EncodeEventJournalFrame(event(t), startCursor())
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := contracts.EncodeEventJournalFrame(event(t), end)
	if err != nil {
		t.Fatal(err)
	}
	cp, sig, ctx := signed(t, Snapshot{Receipt: Receipt{Start: startCursor(), End: end}, Data: first})
	_, anchor, err := contracts.VerifyJournalCheckpoint(cp, sig, ctx)
	if err != nil {
		t.Fatal(err)
	}
	trust := contracts.JournalExportContext{Source: ctx, ExpectedNext: anchor,
		MaxBytes: testLimits().MaxBytes, MaxFrames: testLimits().MaxFrames}
	if got, err := InspectRotationCapacity(dir, testLimits()); err != nil || !got.RecoveryRequired || got.Segments != 2 {
		t.Fatal("interrupted rotation did not signal recovery", got, err)
	}
	if _, err := ExportPublishedSegment(dir, testName, trust); err != nil {
		t.Fatal("previous checkpoint no longer verifies", err)
	}
	if out, err := ExportPublishedSegment(dir, otherName, trust); err == nil || out != nil {
		t.Fatal("treated an uncheckpointed acknowledgement as published")
	}
	if s, err := CreateNextSegment(t.Context(), dir, thirdSegment, []RetainedSegment{{Name: testName, Trust: trust}}, testLimits()); s != nil || !errors.Is(err, ErrRotationHistory) {
		t.Fatal("rotated past an uncommitted successor", err)
	}
	if !bytes.Equal(first, readFile(t, filepath.Join(path, testName))) ||
		!bytes.Equal(second, readFile(t, filepath.Join(path, otherName))) {
		t.Fatal("interruption lost acknowledged frames")
	}
}

// Model a change by a noncooperating writer between authenticated reads
// or after the allocation scan. Keep the fixture deterministic on ext4.
type rotationContext struct {
	context.Context
	calls    int
	changeAt int
	change   func()
}

func (c *rotationContext) Err() error {
	c.calls++
	if c.calls == c.changeAt {
		c.change()
	}
	return c.Context.Err()
}

func TestJournalRotationRechecksRetainedHistory(t *testing.T) {
	for stage, at := range map[string]int{"between reads": 3, "after inventory": 4} {
		for _, change := range []string{"segment", "checkpoint", "signer", "head"} {
			t.Run(stage+"/"+change, func(t *testing.T) {
				dir, path := testDirectory(t)
				first := create(t, dir, testLimits())
				appendEvent(t, first)
				a := sealForRotation(t, first, initialAnchor())
				next, err := CreateNextSegment(t.Context(), dir, otherName, []RetainedSegment{a}, testLimits())
				if err != nil {
					t.Fatal(err)
				}
				appendEvent(t, next)
				b := sealForRotation(t, next, a.Trust.ExpectedNext)
				history := []RetainedSegment{a, b}
				history[0].Trust.Source.Authority.PublicKey = bytes.Clone(a.Trust.Source.Authority.PublicKey)
				entry := a.Name
				if change == "checkpoint" {
					entry += ".checkpoint"
				}
				target := filepath.Join(path, entry)
				data := readFile(t, target)
				saved := filepath.Join(t.TempDir(), "original")
				ctx := &rotationContext{Context: t.Context(), changeAt: at, change: func() {
					switch change {
					case "signer":
						history[0].Trust.Source.Authority.PublicKey[0] ^= 1
					case "head":
						history[1].Trust.ExpectedNext = a.Trust.ExpectedNext
					default:
						if err := os.Rename(target, saved); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(target, data, 0600); err != nil {
							t.Fatal(err)
						}
					}
				}}
				s, err := CreateNextSegment(ctx, dir, thirdSegment, history, testLimits())
				if s != nil {
					_ = s.Close()
					t.Fatal("rotation accepted changed history")
				}
				if ctx.calls < at || err == nil {
					t.Fatal("missed rotation boundary", ctx.calls, err)
				}
				if _, err := os.Lstat(filepath.Join(path, thirdSegment)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("rotation created a successor", err)
				}
				if (change == "segment" || change == "checkpoint") && !bytes.Equal(readFile(t, saved), data) {
					t.Fatal("original publication changed")
				}
				for _, member := range []RetainedSegment{a, b} {
					if _, err := ExportPublishedSegment(dir, member.Name, member.Trust); err != nil {
						t.Fatal("retained history no longer verifies", err)
					}
				}
			})
		}
	}
}
