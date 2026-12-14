package alertmigration

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

func start() v5.JournalCursor {
	return v5.JournalCursor{JournalID: "private", Identity: v5.NodeIdentity{ClusterID: "lab", NodeID: "first", Epoch: "one"}, NextSequence: 1, PreviousSHA256: strings.Repeat("0", 64)}
}

func records(t *testing.T) []Input {
	t.Helper()
	frozen, err := os.ReadFile("../../../../testdata/contracts/waf-events-v4.02.8.ndjson")
	if err != nil || digest(frozen) != "e88201e4a24714959cd640bbc0ac06faab18206bd48263992fe9dcbfc7f8d942" {
		t.Fatal("changed frozen source", err)
	}
	lines := bytes.Split(bytes.TrimSuffix(frozen, []byte("\n")), []byte("\n"))
	if len(lines) != 6 {
		t.Fatal("unexpected record count")
	}
	out := make([]Input, len(lines))
	for i, line := range lines {
		out[i] = Input{Document: bytes.Clone(line), OriginalSHA256: digest(line), EventID: fmt.Sprintf("record.%d", i), SourceID: "local", ReceivedAt: "2026-03-15T12:00:00Z"}
	}
	return out
}

func prepare(t *testing.T) Plan {
	t.Helper()
	p, err := Prepare(start(), records(t))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func authorize(t *testing.T, r Review) Approval {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	context := v5.JournalCheckpointContext{
		Anchor:    v5.JournalCheckpointAnchor{Cursor: r.Start, NextSequence: 1, PreviousSHA256: strings.Repeat("0", 64)},
		Authority: v5.JournalCheckpointAuthority{JournalID: r.Start.JournalID, Identity: r.Start.Identity, KeyID: "fixture", PublicKey: public, FirstSequence: 1, LastSequence: 1},
	}
	position := func(c v5.JournalCursor) v5.JournalPosition {
		return v5.JournalPosition{NextSequence: strconv.FormatUint(c.NextSequence, 10), PreviousSHA256: c.PreviousSHA256}
	}
	cp := v5.JournalCheckpoint{Schema: v5.JournalCheckpointSchema, CheckpointID: "test", Sequence: "1", KeyID: context.Authority.KeyID,
		JournalID: r.Start.JournalID, Identity: r.Start.Identity, PreviousCheckpointSHA256: context.Anchor.PreviousSHA256,
		Start: position(r.Start), End: position(r.End), SegmentBytes: strconv.Itoa(r.SegmentBytes), RecordedAt: "2026-03-15T12:00:01Z", ClockQuality: "unknown"}
	doc, err := v5.EncodeJournalCheckpoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := v5.JournalCheckpointSigningMessage(cp)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, msg)
	_, next, err := v5.VerifyJournalCheckpoint(doc, sig, context)
	if err != nil {
		t.Fatal(err)
	}
	return Approval{Expected: r, Name: r.Name(), Authority: context, Next: next, Checkpoint: doc, Signature: sig}
}

func staging(t *testing.T) (*os.Root, *os.File) {
	t.Helper()
	path, err := os.MkdirTemp(t.TempDir(), "stage-")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root, openStage(t, root)
}

func openStage(t *testing.T, root *os.Root) *os.File {
	t.Helper()
	dir, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	return dir
}

func TestMigrationFrozenSelection(t *testing.T) {
	in := records(t)
	p, err := Prepare(start(), in)
	if err != nil {
		t.Fatal(err)
	}
	if p.Review().Count != 6 || p.Review().End.NextSequence != 7 || p.Review().SourceBytes != 815 {
		t.Fatal("wrong review")
	}
	for i, e := range p.Events() {
		if e.EventID.Value != in[i].EventID || e.Provenance.OriginalSHA256.Value != in[i].OriginalSHA256 ||
			e.NodeID.Value != "first" || e.ClockQuality != "unknown" || e.Layer.State != v5.Unavailable ||
			e.ActionRef.State != v5.Unavailable || e.Severity.State != v5.Unavailable || e.ControlRef.State != v5.Unavailable {
			t.Fatal("invented historical claim", i)
		}
	}
	copyOfEvents := p.Events()
	copyOfEvents[0].EventID.Value = "changed"
	in[0].Document[0] ^= 1
	if p.Events()[0].EventID.Value == copyOfEvents[0].EventID.Value || prepare(t).Review() != p.Review() {
		t.Fatal("shared mutable state")
	}
}

func TestMigrationNoPartialPreview(t *testing.T) {
	for _, name := range []string{"empty", "size", "bytes", "count", "duplicate", "hash", "invalid", "source", "time", "alias", "cursor"} {
		t.Run(name, func(t *testing.T) {
			in := records(t)
			c := start()
			last := &in[len(in)-1]
			switch name {
			case "empty":
				in = nil
			case "size":
				last.Document = make([]byte, v5.MaxDocumentBytes+1)
			case "count":
				in = make([]Input, MaxEvents+1)
			case "bytes":
				base := in[0]
				base.Document = append(bytes.Clone(base.Document), bytes.Repeat([]byte(" "), v5.MaxDocumentBytes-len(base.Document))...)
				base.OriginalSHA256 = digest(base.Document)
				in = make([]Input, MaxSourceBytes/v5.MaxDocumentBytes+1)
				for i := range in {
					in[i] = base
					in[i].EventID = fmt.Sprintf("item%d", i)
				}
				if _, err := Prepare(c, in[:len(in)-1]); err != nil {
					t.Fatal("exact byte limit", err)
				}
			case "duplicate":
				last.EventID = in[0].EventID
			case "hash":
				last.Document = append(last.Document, ' ')
			case "invalid":
				last.Document = []byte("{}")
				last.OriginalSHA256 = digest(last.Document)
			case "source":
				last.SourceID = ""
			case "time":
				last.ReceivedAt = "unverified"
			case "alias":
				last.Document = append([]byte("{\"Action\":\"DETECTED\","), last.Document[1:]...)
				last.OriginalSHA256 = digest(last.Document)
			case "cursor":
				c.NextSequence = ^uint64(0) - 1
			}
			p, err := Prepare(c, in)
			if !errors.Is(err, ErrSelection) || len(p.Events()) != 0 || p.Review() != (Review{}) {
				t.Fatal("partial preview escaped", err)
			}
		})
	}
}

func TestMigrationReopenAndRepeat(t *testing.T) {
	p := prepare(t)
	a := authorize(t, p.Review())
	root, d := staging(t)
	result, err := p.Stage(d, a)
	if err != nil || len(result) == 0 || bytes.Contains(result, []byte("record.")) {
		t.Fatal("invalid receipt", err)
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	again := openStage(t, root)
	if b, err := p.Stage(again, a); !errors.Is(err, ErrReconcile) || b != nil {
		t.Fatal("overwrote prior publication")
	}
	recovered, err := prepare(t).Recover(again, a)
	if err != nil || !bytes.Equal(recovered, result) {
		t.Fatal("changed historical receipt", err)
	}
	// A second valid signature under a different key is not the selected one.
	other := authorize(t, p.Review())
	if b, err := p.Recover(again, other); !errors.Is(err, ErrReconcile) || b != nil {
		t.Fatal("accepted other signer")
	}
	if err = root.WriteFile(a.Name, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := p.Recover(again, a); !errors.Is(err, ErrReconcile) || b != nil {
		t.Fatal("mutated history accepted")
	}
}

func TestMigrationRequiresExactApproval(t *testing.T) {
	p := prepare(t)
	_, d := staging(t)
	for _, change := range []func(*Approval){
		func(a *Approval) { a.Signature[0] ^= 1 }, func(a *Approval) { a.Expected.Count++ },
		func(a *Approval) { a.Authority.Anchor.Cursor.Identity.Epoch = "later" },
		func(a *Approval) { a.Next.PreviousSHA256 = strings.Repeat("c", 64) },
		func(a *Approval) { a.Name = "segment-" + strings.Repeat("f", 32) + ".swj" },
	} {
		a := authorize(t, p.Review())
		change(&a)
		if b, err := p.Stage(d, a); !errors.Is(err, ErrApproval) || b != nil {
			t.Fatal("accepted mismatched approval")
		}
	}
	in := records(t)
	in[0], in[1] = in[1], in[0]
	changed, err := Prepare(start(), in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := changed.Stage(d, authorize(t, p.Review())); !errors.Is(err, ErrApproval) {
		t.Fatal("changed order accepted")
	}
	if files, err := d.ReadDir(-1); err != nil || len(files) != 0 {
		t.Fatal("preflight left artifacts")
	}
}

func TestMigrationIncompleteStagePreservesEveryPrefix(t *testing.T) {
	p := prepare(t)
	a := authorize(t, p.Review())
	for n := 0; n <= p.review.Count; n++ {
		root, d := staging(t)
		segment, err := journal.CreateSegment(d, a.Name, p.review.Start, journal.Limits{MaxFrames: MaxEvents, MaxBytes: MaxSegmentBytes})
		if err != nil {
			t.Fatal(err)
		}
		cursor := p.review.Start
		for _, e := range p.events[:n] {
			body, err := v5.EncodeEvent(e)
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := segment.Append(cursor, body)
			if err != nil {
				t.Fatal(err)
			}
			cursor = receipt.End
		}
		if err = segment.Close(); err != nil {
			t.Fatal(err)
		}
		before, err := root.ReadFile(a.Name)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := p.Recover(d, a); !errors.Is(err, ErrReconcile) || b != nil {
			t.Fatal("accepted unsigned prefix", n)
		}
		if _, err := p.Stage(d, a); !errors.Is(err, ErrReconcile) {
			t.Fatal("replaced abandoned prefix", n)
		}
		after, err := root.ReadFile(a.Name)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("interrupted bytes changed", n)
		}
	}
}

func TestMigrationRejectsOrphanCheckpointBeforeCreation(t *testing.T) {
	p := prepare(t)
	a := authorize(t, p.Review())
	original, d := staging(t)
	if _, err := p.Stage(d, a); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := original.ReadFile(a.Name + ".checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{a.Name + ".checkpoint", a.Name + ".checkpoint.pending", "unrelated"} {
		root, dest := staging(t)
		if err = root.WriteFile(name, checkpoint, 0600); err != nil {
			t.Fatal(err)
		}
		// Exhaust the caller's directory stream. Staging needs its own view.
		if _, err = dest.ReadDir(-1); err != nil {
			t.Fatal(err)
		}
		if b, err := p.Stage(dest, a); b != nil || !errors.Is(err, ErrReconcile) || !errors.Is(err, journal.ErrConflict) {
			t.Fatal("populated stage accepted", err)
		}
		if b, err := p.Recover(dest, a); b != nil || !errors.Is(err, ErrReconcile) {
			t.Fatal("missing segment reconstructed")
		}
		if _, err = root.Stat(a.Name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected segment", err)
		}
		if got, err := root.ReadFile(name); err != nil || !bytes.Equal(got, checkpoint) {
			t.Fatal("orphaned data changed", err)
		}
	}
}
