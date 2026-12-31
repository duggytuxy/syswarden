package barracuda

import (
	"io"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	v5 "syswarden-core/contracts/v5"
)

func TestBarracudaRelayFramesKeepRequestAndAddressCountsSeparate(t *testing.T) {
	frame := func(s string) string { return strconv.Itoa(len(s)) + " " + s }
	first := strings.TrimSuffix(sample, "\n")
	later := strings.Replace(first, "row-1", "row-2", 1)
	v6 := strings.NewReplacer("row-1", "row-3", "192.0.2.1", "2001:db8::1").Replace(first)
	other := strings.NewReplacer("row-1", "row-4", "DENY", "WARNING").Replace(first)
	unlocked := strings.NewReplacer("row-1", "row-5", "Locked", "None").Replace(first)
	raw := frame(first) + frame(later) + frame(v6) + frame(other) + frame(unlocked) + frame(v6)
	want := v5.BarracudaFrames{Schema: v5.BarracudaFramesSchema, Frames: 6, Duplicates: 1, IPv4: 4, IPv6: 1, Denials: 4, LockedDenials: 3, OtherLocks: 1, Clients: 2}
	got, err := ReadFrames(iotest.OneByteReader(strings.NewReader(raw)))
	if err != nil || got != want {
		t.Fatal(got, err)
	}
	if _, err := v5.EncodeBarracudaFrames(got); err != nil {
		t.Fatal(err)
	}
	full := strings.Repeat(frame(first), maxRows)
	if got, err := ReadFrames(strings.NewReader(full)); err != nil || got.Duplicates != 255 || got.Frames != 256 {
		t.Fatal(got, err)
	}
	large := strings.Replace(first, "shop", strings.Repeat("x", 128), 1)
	large = strings.Replace(large, "rule-7", strings.Repeat("y", 128), 1)
	for _, in := range []io.Reader{
		nil, strings.NewReader(""), strings.NewReader(full + frame(first)), strings.NewReader(strings.Repeat(frame(large), maxRows)),
		strings.NewReader(raw[:len(raw)-1]), strings.NewReader("+" + raw), strings.NewReader("0" + raw), strings.NewReader(raw + "0 "),
		strings.NewReader(raw + "\n"), strings.NewReader(raw + "1025 " + strings.Repeat("x", 1025)), strings.NewReader(raw + " 1 "),
		strings.NewReader(frame(first + "\n" + later)), strings.NewReader(frame(first + "\r")),
		strings.NewReader(raw + frame(strings.Replace(first, "shop", "store", 1))),
		strings.NewReader(raw + frame(strings.Replace(first, "Locked", "None", 1))),
		io.MultiReader(strings.NewReader(raw), iotest.ErrReader(io.ErrUnexpectedEOF)),
	} {
		if got, err := ReadFrames(in); err == nil || got != (v5.BarracudaFrames{}) {
			t.Fatal("incomplete or inconsistent export produced a summary", got)
		}
	}
}
