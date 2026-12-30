package response

import (
	"bytes"
	"testing"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/barracuda"
)

func TestBarracudaTimelineRequiresRecoveredHistory(t *testing.T) {
	for _, repeat := range []bool{false, true} {
		f := makeBarracudaFixture(t, repeat)
		h, err := f.pair.Recover(f.data, f.checkpoint, f.signature, f.pins)
		if err != nil {
			t.Fatal(err)
		}
		want := v5.BarracudaTimeline{Schema: v5.BarracudaTimelineSchema, FirstDenials: 1}
		if !repeat {
			want.NewDenials = 1
			want.Later = 1
			want.LaterClients = 1
		}
		report, err := v5.EncodeBarracudaTimeline(want)
		if err != nil || h.VerifyTimeline(report) != nil {
			t.Fatal("failed to replay counts", err)
		}
		want.FirstDenials++
		other, err := v5.EncodeBarracudaTimeline(want)
		if err != nil || h.VerifyTimeline(other) == nil || h.VerifyTimeline(bytes.TrimSpace(report)) == nil || (barracuda.History{}).VerifyTimeline(report) == nil {
			t.Fatal("accepted unsupported counts")
		}
		verifyRefusal := func(b []byte, pins barracuda.Recovery) {
			t.Helper()
			partial, err := f.pair.Recover(b, f.checkpoint, f.signature, pins)
			if err == nil || partial.VerifyTimeline(report) == nil {
				t.Fatal("accepted report after incomplete recovery")
			}
		}
		verifyRefusal(f.data[:len(f.data)-1], f.pins)
		pins := f.pins
		pins.InputSHA256 = fingerprint(f.data)
		verifyRefusal(f.data, pins)
		pins = f.pins
		pins.Expected.Cursor.NextSequence++
		verifyRefusal(f.data, pins)
	}
}
