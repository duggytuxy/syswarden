package cloudflare

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"syswarden-core/config"
	v5 "syswarden-core/contracts/v5"
)

func packReplay(t *testing.T, raw string) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, err := io.WriteString(writer, raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func replayExample() (string, string, v5.CloudflareReplay) {
	part := strings.Replace(sample, "\"MatchIndex\":0", "\"MatchIndex\":1", 1)
	later := strings.NewReplacer("13:00:00", "13:00:02", "0123456789abcdef", "1123456789abcdef").Replace(sample)
	return part, later, v5.CloudflareReplay{Schema: v5.CloudflareReplaySchema, Exports: 3, Deliveries: 5, Unique: 3, Within: 1, Prior: 1, Groups: 2, Blocks: 2, Clients: 1, Repeated: 1}
}

func TestCloudflareReplayRevisesEarlierGroups(t *testing.T) {
	part, later, want := replayExample()
	raw := part + part + "\n" + sample + "\n" + sample + later
	for _, in := range []io.Reader{strings.NewReader(raw), iotest.OneByteReader(bytes.NewReader(packReplay(t, raw)))} {
		if got, err := Replay(in, selected()); err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	for _, change := range [][2]string{{"13:00:02", "13:00:00"}, {"1123456789abcdef", "0123456789abcdef"}} {
		got, err := Replay(strings.NewReader(strings.Replace(raw, change[0], change[1], 1)), selected())
		if err != nil || got.Blocks != 2 || got.Repeated != 0 {
			t.Fatal(got, err)
		}
	}
	gap := strings.Replace(part, "\"MatchIndex\":1", "\"MatchIndex\":2", 1)
	raw = sample + later + "\n" + gap + strings.Replace(later, "demo", "other", 1) + "\n" + strings.Replace(part, "192.0.2.1", "2001:db8::1", 1) + strings.NewReplacer("192.0.2.1", "2001:db8::2", "block", "challenge").Replace(sample)
	got, err := Replay(strings.NewReader(raw), selected())
	if err != nil || got.Ambiguous != 1 || got.Gaps != 1 || got.Missing != 1 || got.Other != 1 || got.Clients != 0 || got.Blocks != 0 {
		t.Fatal(got, err)
	}
	row := strings.Repeat(" ", maxBytes/maxLines-len(sample)) + sample
	batch := strings.Repeat(row, maxLines)
	full := strings.Repeat(batch+"\n", 7) + batch
	if len(full) != maxReplayBytes {
		t.Fatal("wrong fixture")
	}
	got, err = Replay(bytes.NewReader(packReplay(t, full)), selected())
	if err != nil || got.Deliveries != 2048 || got.Unique != 1 || got.Prior != 7 || got.Within != 2040 || got.Blocks != 1 || got.Repeated != 0 {
		t.Fatal(got, err)
	}
}

func TestCloudflareReplayRequiresCompleteBoundedInput(t *testing.T) {
	plain := sample + "\n" + sample
	if _, err := Replay(strings.NewReader(plain), config.CloudflareConfig{}); err == nil {
		t.Fatal("missing approval")
	}
	z := packReplay(t, plain)
	damaged := bytes.Clone(z)
	damaged[len(damaged)-8] ^= 1
	for _, in := range []io.Reader{
		nil, strings.NewReader(sample), strings.NewReader(plain + "\n"), strings.NewReader(plain[:len(plain)-1]),
		strings.NewReader(plain + "\n\n" + sample), strings.NewReader("\n" + plain),
		strings.NewReader(strings.Repeat(sample+"\n", 8) + sample), strings.NewReader(plain + "\n" + strings.Repeat(sample, maxLines+1)),
		strings.NewReader(plain + "\n" + strings.Replace(sample, "shop.", "news.", 1)), strings.NewReader(plain + "\n" + strings.Replace(sample, "block", "allow", 1)),
		bytes.NewReader(z[:2]), bytes.NewReader(z[:len(z)-1]), bytes.NewReader(damaged),
		bytes.NewReader(bytes.Repeat(z, 2)), bytes.NewReader(append(bytes.Clone(z), ' ')),
		strings.NewReader(strings.Repeat(" ", maxReplayWire+1)), strings.NewReader(strings.Repeat(" ", maxReplayBytes+1)),
		bytes.NewReader(packReplay(t, strings.Repeat(" ", maxReplayBytes+1))),
		io.MultiReader(bytes.NewReader(z), iotest.ErrReader(io.ErrUnexpectedEOF)),
	} {
		if got, err := Replay(in, selected()); err == nil || got != (v5.CloudflareReplay{}) {
			t.Fatal("reported incomplete input", got)
		}
	}
}

func TestCloudflareReplayBindsOuterAnchorsAndEveryDelivery(t *testing.T) {
	start, at, window := signedWindows(t)
	part, later, want := replayExample()
	a := window(start, at, "scope", part+part)
	b := window(a.Pins.Expected, at.Add(2*time.Second), "scope", sample)
	c := window(b.Pins.Expected, at.Add(4*time.Second), "scope", sample+later)
	end := c.Pins.Expected
	wire, err := v5.EncodeCloudflareReplay(want)
	if err != nil || VerifyReplay(wire, start, end, a, b, c) != nil {
		t.Fatal("valid signed interval rejected", err)
	}
	wrong := b
	wrong.Frames = wrong.Frames[1:]
	swapped := b
	swapped.Pins.ExportSHA256 = c.Pins.ExportSHA256
	foreign := window(a.Pins.Expected, at.Add(2*time.Second), "other", sample)
	early := window(a.Pins.Expected, at.Add(time.Millisecond), "scope", sample)
	for _, seq := range [][]ChainWindow{nil, {a, c}, {a, c, b}, {a, b, b, c}, {a, wrong, c}, {a, swapped, c}, {a, foreign, c}, {a, early, c}} {
		if VerifyReplay(wire, start, end, seq...) == nil {
			t.Fatal("accepted inconsistent receipt")
		}
	}
	want.Repeated = 0
	altered, err := v5.EncodeCloudflareReplay(want)
	if err != nil || VerifyReplay(altered, start, end, a, b, c) == nil {
		t.Fatal("trusted reported counts")
	}
	pair, err := Replay(strings.NewReader(sample+"\n"+sample+later), selected())
	if err != nil {
		t.Fatal(err)
	}
	shorter, err := v5.EncodeCloudflareReplay(pair)
	if err != nil || VerifyReplay(shorter, a.Pins.Expected, end, b, c) != nil || VerifyReplay(shorter, start, end, b, c) == nil || VerifyReplay(shorter, a.Pins.Expected, b.Pins.Expected, b, c) == nil {
		t.Fatal("range mismatch")
	}
}
