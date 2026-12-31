package cloudflare

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func retained(raw string, w ChainWindow) RetainedExport {
	return RetainedExport{Export: strings.NewReader(raw), Frames: bytes.NewReader(w.Frames), Checkpoint: bytes.NewReader(w.Checkpoint), Signature: bytes.NewReader(w.Signature), Pins: w.Pins}
}

func TestCloudflareRestartReopensEveryPinnedExportBeforeComparing(t *testing.T) {
	start, at, window := signedWindows(t)
	part, later, _ := replayExample()
	a := window(start, at, "scope", part+part)
	b := window(a.Pins.Expected, at.Add(2*time.Second), "scope", sample)
	c := window(b.Pins.Expected, at.Add(4*time.Second), "scope", sample+later)
	end := c.Pins.Expected
	open := func() []RetainedExport {
		return []RetainedExport{retained(part+part, a), retained(sample, b), retained(sample+later, c)}
	}
	want := v5.CloudflareChanges{Schema: v5.CloudflareChangesSchema, Exports: 3, Deliveries: 2, NewRecords: 1, Repeats: 1, Previous: 1, Retained: 1, New: 1, Current: 2}
	if got, e := RecoverChanges(selected(), start, end, open()...); e != nil || got != want {
		t.Fatal(got, e)
	}
	refuse := func(begin, finish v5.JournalCheckpointAnchor, items ...RetainedExport) {
		t.Helper()
		if got, e := RecoverChanges(selected(), begin, finish, items...); e == nil || got != (v5.CloudflareChanges{}) {
			t.Fatal("released incomplete or unauthenticated comparison", got)
		}
	}
	refuse(start, end, open()[:2]...)
	refuse(start, end, open()[1:]...)
	refuse(a.Pins.Expected, end, open()...)
	refuse(start, b.Pins.Expected, open()...)
	for _, edit := range []func([]RetainedExport){
		func(items []RetainedExport) { items[1], items[2] = items[2], items[1] },
		func(items []RetainedExport) { items[0].Export = strings.NewReader(part) },
		func(items []RetainedExport) { items[2].Pins.Account = "other" },
		func(items []RetainedExport) { items[2].Pins.Context.Authority.PublicKey = nil },
		func(items []RetainedExport) {
			items[1].Signature = items[0].Signature
			items[0].Signature = bytes.NewReader(a.Signature)
		},
		func(items []RetainedExport) { items[1].Checkpoint = nil },
		func(items []RetainedExport) { items[1].Frames = bytes.NewReader(b.Frames[1:]) },
		func(items []RetainedExport) {
			items[2].Signature = io.MultiReader(items[2].Signature, strings.NewReader("x"))
		},
		func(items []RetainedExport) {
			items[2].Frames = io.MultiReader(items[2].Frames, iotest.ErrReader(io.ErrUnexpectedEOF))
		},
		func(items []RetainedExport) {
			items[2] = retained(sample+later, window(b.Pins.Expected, at.Add(2500*time.Millisecond), "scope", sample+later))
		},
	} {
		items := open()
		edit(items)
		refuse(start, items[2].Pins.Expected, items...)
	}
}
