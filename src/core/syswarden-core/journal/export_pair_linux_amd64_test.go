package journal

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"

	"golang.org/x/sys/unix"
)

func TestJournalPairDeliveryIsSeparateAndIndivisible(t *testing.T) {
	dir, g, receipts := prepareReviewPair(t)
	comparison := comparisonInputs(t, pairBytes(t, g))
	g.Schema = ExportPairSchema
	export := comparisonInputs(t, pairBytes(t, g))
	expected := bytes.Join([][]byte{[]byte(contracts.JournalPairSchema), receipts[0], receipts[1]}, []byte{'\n'})
	check := func(grant *os.File, want []byte, sample func(*os.File) time.Time) {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		calls := 0
		ok := ExportPublicationPair(dir, grant, w, func() time.Time {
			calls++
			if calls == 2 && sample != nil {
				return sample(w)
			}
			return reviewTime()
		})
		if w.Close() != nil {
			t.Fatal("pipe close failed")
		}
		data, err := io.ReadAll(r)
		if err != nil || ok != bytes.Equal(want, expected) || !bytes.Equal(data, want) || (sample != nil && calls != 2) {
			t.Fatal("unexpected pair output", ok, len(data), calls, err)
		}
	}
	check(comparison, nil, nil)
	check(export, expected, func(_ *os.File) time.Time {
		if lease, err := openDirectory(dir); !errors.Is(err, ErrLocked) {
			if lease != nil {
				_ = lease.Close()
			}
			t.Fatal("writer exclusion lost during handoff")
		}
		return reviewTime()
	})
	pair, err := contracts.SplitJournalReceiptPair(expected)
	if err != nil {
		t.Fatal(err)
	}
	first, second := comparisonInputs(t, pair[0]), comparisonInputs(t, pair[1])
	if !ComparePublicationPair(dir, comparison, first, second, reviewTime) ||
		ComparePublicationPair(dir, export, first, second, reviewTime) ||
		ComparePublicationPair(dir, export, nil, nil, reviewTime) ||
		ExportPublicationPair(dir, export, first, reviewTime) {
		t.Fatal("role separation or reopening failed")
	}
	check(export, nil, func(_ *os.File) time.Time { return time.Unix(g.Until, 0) })
	check(export, []byte("occupied"), func(w *os.File) time.Time {
		if _, err := w.WriteString("occupied"); err != nil {
			t.Fatal(err)
		}
		return reviewTime()
	})
	check(export, expected, nil)
	for i := range g.Publications {
		changed := g
		changed.Publications[i].Trust.Source.Authority.KeyID = "other"
		check(comparisonInputs(t, pairBytes(t, changed)), nil, nil)
	}
	// A late change to either publication must suppress the entire output.
	check(export, nil, func(_ *os.File) time.Time {
		if err := unix.Renameat(int(dir.Fd()), g.Publications[1].Name, int(dir.Fd()), "moved"); err != nil {
			t.Fatal(err)
		}
		return reviewTime()
	})
}
