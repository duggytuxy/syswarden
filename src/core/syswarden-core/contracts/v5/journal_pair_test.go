package v5

import (
	"bytes"
	"errors"
	"testing"
)

func TestJournalPairFramingPreservesIndependentReceiptBytes(t *testing.T) {
	data, cp, sig, trust := exportFixture(t)
	r, err := ReadJournalReceipt(data, cp, sig, trust)
	expected := fixture(t, "journal-export-two-events.json")
	if err != nil || !bytes.Equal(r.Bytes(), expected) {
		t.Fatal("original receipt changed", err)
	}
	copyOf := r.Bytes()
	clear(copyOf)
	if !bytes.Equal(r.Bytes(), expected) {
		t.Fatal("receipt shared caller storage")
	}
	if changed, err := ReadJournalReceipt(data, cp, nil, trust); err == nil || changed.Bytes() != nil {
		t.Fatal("unauthenticated receipt")
	}
	for _, other := range []JournalReceipt{{}, r, {wire: "other", start: r.start}} {
		if raw, err := JournalReceiptPair(r, other); !errors.Is(err, ErrJournalExportAnchor) || raw != nil {
			t.Fatal("joined unknown or disconnected receipt")
		}
	}
	// Exercise the transport independently of journal authentication.
	raw := []byte(JournalPairSchema + "\nfirst\nsecond")
	pair, err := SplitJournalReceiptPair(raw)
	clear(raw)
	if err != nil || string(pair[0]) != "first" || string(pair[1]) != "second" {
		t.Fatal("framing changed a record")
	}
	prefix := JournalPairSchema + "\n"
	for _, input := range []string{"", "first\nsecond", prefix + "one", prefix + "\ntwo", prefix + "one\n", prefix + "one\none",
		prefix + "first\r\nsecond", prefix + "first\nsecond\n", prefix + "one\ntwo\nthree", prefix + "a\n\x00",
		prefix + string(bytes.Repeat([]byte{'a'}, MaxJournalExportBytes+1)) + "\nb", string(make([]byte, MaxJournalPairBytes+1))} {
		got, err := SplitJournalReceiptPair([]byte(input))
		if err == nil || got[0] != nil || got[1] != nil {
			t.Fatal("ambiguous receipt pair")
		}
	}
}
