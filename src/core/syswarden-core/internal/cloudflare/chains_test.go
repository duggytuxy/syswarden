package cloudflare

import (
	"crypto/ed25519"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestCloudflareChainsHandleGapsRedeliveryAndAmbiguity(t *testing.T) {
	match := func(index string) string { return strings.Replace(sample, `"MatchIndex":0`, `"MatchIndex":`+index, 1) }
	ip6 := func(row string) string { return strings.Replace(row, "192.0.2.1", "2001:db8::1", 1) }
	earlier := func(row string) string { return strings.Replace(row, "13:00:00", "12:59:59", 1) }
	otherRay := func(row string) string { return strings.Replace(row, "0123456789abcdef", "1123456789abcdef", 1) }
	// A shared Ray ID cannot join two addresses or two different seconds.
	first := []string{match("1"), match("1"), ip6(sample), earlier(sample), otherRay(match("65535"))}
	next := []string{sample, match("1"), ip6(match("65535")), strings.Replace(earlier(sample), "demo", "other", 1),
		strings.Replace(otherRay(ip6(sample)), "block", "challenge", 1)}
	want := v5.CloudflareChains{Schema: v5.CloudflareChainsSchema, Unique: 8, Duplicates: 2, Groups: 5, Block: 1, Other: 1, MissingFinal: 1, Gaps: 1, Ambiguous: 1, Resolved: 1}
	check := func(a, b string, want v5.CloudflareChains) {
		t.Helper()
		got, err := Reconcile(strings.NewReader(a+"\n"+b), selected())
		if err != nil || got != want {
			t.Fatal(got, err)
		}
		if _, err := v5.EncodeCloudflareChains(got); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 4 {
		check(strings.Join(first, ""), strings.Join(next, ""), want)
		if i%2 == 0 {
			slices.Reverse(first)
		} else {
			slices.Reverse(next)
		}
	}
	check(sample+match("2"), match("1"), v5.CloudflareChains{Schema: v5.CloudflareChainsSchema, Unique: 3, Groups: 1, Block: 1, Resolved: 1})
	check(sample, sample, v5.CloudflareChains{Schema: v5.CloudflareChainsSchema, Unique: 1, Duplicates: 1, Groups: 1, Block: 1})
	check(sample, strings.Replace(sample, "demo", "other", 1), v5.CloudflareChains{Schema: v5.CloudflareChainsSchema, Unique: 2, Groups: 1, Ambiguous: 1})
	check(match("2"), sample, v5.CloudflareChains{Schema: v5.CloudflareChainsSchema, Unique: 2, Groups: 1, Gaps: 1})
	for _, in := range []io.Reader{nil, strings.NewReader(sample + "\n" + strings.Replace(sample, "block", "allow", 1)), strings.NewReader(sample + "\n" + strings.Replace(sample, "shop.", "news.", 1)), io.MultiReader(strings.NewReader(sample+"\n"+sample), iotest.ErrReader(io.ErrUnexpectedEOF))} {
		if got, err := Reconcile(in, selected()); err == nil || got != (v5.CloudflareChains{}) {
			t.Fatal("released incomplete comparison")
		}
	}
}

type windowBuilder func(v5.JournalCheckpointAnchor, time.Time, string, string) ChainWindow

func signedWindows(t *testing.T) (v5.JournalCheckpointAnchor, time.Time, windowBuilder) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	zero := strings.Repeat("0", 64)
	id := v5.NodeIdentity{ClusterID: "lab", NodeID: "receiver", Epoch: "first"}
	start := v5.JournalCheckpointAnchor{Cursor: v5.JournalCursor{JournalID: "evidence", Identity: id, NextSequence: 1, PreviousSHA256: zero}, NextSequence: 1, PreviousSHA256: zero}
	at := time.Date(2026, 1, 2, 13, 0, 1, 0, time.UTC)
	pos := func(c v5.JournalCursor) v5.JournalPosition {
		return v5.JournalPosition{NextSequence: strconv.FormatUint(c.NextSequence, 10), PreviousSHA256: c.PreviousSHA256}
	}
	window := func(anchor v5.JournalCheckpointAnchor, when time.Time, account, raw string) ChainWindow {
		t.Helper()
		batch, err := Read(strings.NewReader(raw), selected())
		if err != nil {
			t.Fatal(err)
		}
		frames, end, err := batch.Segment(anchor.Cursor, account, when)
		if err != nil {
			t.Fatal(err)
		}
		seq := strconv.FormatUint(anchor.NextSequence, 10)
		cp := v5.JournalCheckpoint{Schema: v5.JournalCheckpointSchema, CheckpointID: "delivery-" + seq, Sequence: seq, KeyID: "archive", JournalID: "evidence", Identity: id, PreviousCheckpointSHA256: anchor.PreviousSHA256, Start: pos(anchor.Cursor), End: pos(end), SegmentBytes: strconv.Itoa(len(frames)), RecordedAt: when.Add(time.Second).Format(time.RFC3339Nano), ClockQuality: "unknown"}
		rawCP, err := v5.EncodeJournalCheckpoint(cp)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := v5.JournalCheckpointSigningMessage(cp)
		if err != nil {
			t.Fatal(err)
		}
		pins := Recovery{Account: account, ExportSHA256: digest([]byte(raw)), Received: when,
			Context:  v5.JournalCheckpointContext{Anchor: anchor, Authority: v5.JournalCheckpointAuthority{JournalID: "evidence", Identity: id, KeyID: "archive", PublicKey: pub, FirstSequence: 1, LastSequence: 4}},
			Expected: v5.JournalCheckpointAnchor{Cursor: end, NextSequence: anchor.NextSequence + 1, PreviousSHA256: digest(rawCP)}}
		return ChainWindow{Batch: batch, Frames: frames, Checkpoint: rawCP, Signature: ed25519.Sign(key, msg), Pins: pins}
	}
	return start, at, window
}

func TestCloudflareChainReplayRequiresAdjacentReceipts(t *testing.T) {
	start, at, window := signedWindows(t)
	part := strings.Replace(sample, `"MatchIndex":0`, `"MatchIndex":1`, 1)
	first := window(start, at, "scope", part)
	anchor := first.Pins.Expected
	later := at.Add(2 * time.Second)
	second := window(anchor, later, "scope", part+sample)
	report, err := v5.EncodeCloudflareChains(v5.CloudflareChains{Schema: v5.CloudflareChainsSchema, Unique: 2, Duplicates: 1, Groups: 1, Block: 1, Resolved: 1})
	if err != nil || VerifyChains(report, first, second) != nil {
		t.Fatal("valid paired history failed", err)
	}
	for _, w := range []ChainWindow{
		window(start, later, "scope", part+sample), window(anchor, later, "other", part+sample),
		window(anchor, at.Add(time.Millisecond), "scope", part+sample), window(anchor, later, "scope", sample),
	} {
		if _, err := w.Batch.Recover(w.Frames, w.Checkpoint, w.Signature, w.Pins); err != nil {
			t.Fatal("independent window must be valid", err)
		}
		if VerifyChains(report, first, w) == nil {
			t.Fatal("accepted inconsistent pair")
		}
	}
	bad := first
	bad.Frames = bad.Frames[1:]
	if VerifyChains(report, bad, second) == nil || VerifyChains(report[1:], first, second) == nil {
		t.Fatal("truncated evidence")
	}
	second.Signature[0] ^= 1
	if VerifyChains(report, first, second) == nil {
		t.Fatal("second checkpoint not verified")
	}
}
