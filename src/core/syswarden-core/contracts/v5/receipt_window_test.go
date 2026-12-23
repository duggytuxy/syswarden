package v5

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestReceiptWindowsPreserveBoundaries(t *testing.T) {
	f := coverageTriageExample()
	f.Events = []TriageEvent{}
	empty, err := f.ReceiptWindows()
	if err != nil || len(empty) != 0 {
		t.Fatal("valid empty page", err)
	}
	// The first group spans two nanoseconds. Both groups have receipts at
	// both boundaries and inside. A third group has only one instant.
	for i, value := range [][2]int{{1, 3}, {2, 2}, {2, 1}, {1, 1}, {3, 2}, {1, 2}, {2, 3}, {1, 3}, {3, 2}} {
		f.Events = append(f.Events, TriageEvent{
			EventRef: fmt.Sprintf("%064x", i+1), Bucket: fmt.Sprintf("%064x", value[0]),
			Layer: "partial/L4", Severity: "stale/high", Receipt: Present,
			ReceivedAt: time.Unix(1, int64(value[1])).UTC().Format(time.RFC3339Nano),
		})
	}
	f.Events[3].Receipt = Stale
	rows, err := f.ReceiptWindows()
	if err != nil || len(rows) != 3 {
		t.Fatal("window count", err)
	}
	for i, want := range [][4]int{{4, 1, 3, 2}, {3, 0, 3, 3}, {2, 0, 0, 2}} {
		r := rows[i]
		if r.Group != i+1 || [4]int{r.Count, r.Stale, r.Between, r.Tied} != want ||
			r.Layer != "partial/L4" || r.Severity != "stale/high" || r.First.After(r.Last) {
			t.Fatalf("group %d: %+v", i, r)
		}
	}
	if rows[0].First.Nanosecond() != 1 || rows[0].Last.Nanosecond() != 3 || rows[2].First != rows[2].Last {
		t.Fatal("lost timestamp precision")
	}
	f.Events[0].EventRef = strings.Repeat("0", 64)
	if got, err := f.ReceiptWindows(); err == nil || got != nil {
		t.Fatal("invalid event returned context")
	}
}

func TestReceiptWindowPopulation(t *testing.T) {
	f := coverageTriageExample()
	e := f.Events[0]
	f.Events = nil
	for i := 1; i <= MaxTriageEvents; i++ {
		e.EventRef = fmt.Sprintf("%064x", i)
		e.Bucket = fmt.Sprintf("%064x", i%53+1)
		e.ReceivedAt = time.Unix(1, int64(i%47)).UTC().Format(time.RFC3339Nano)
		f.Events = append(f.Events, e)
	}
	rows, err := f.ReceiptWindows()
	if err != nil || len(rows) != 53 {
		t.Fatal("bounded input", err)
	}
	for i, row := range rows {
		between, tied := 0, 0
		for j, other := range f.Events {
			if f.Events[i].Bucket == other.Bucket {
				continue
			}
			at := time.Unix(1, int64((j+1)%47)).UTC()
			switch {
			case at.After(row.First) && at.Before(row.Last):
				between++
			case at.Equal(row.First) || at.Equal(row.Last):
				tied++
			}
		}
		if row.Between != between || row.Tied != tied {
			t.Fatal("reference mismatch", i)
		}
	}
	f.Coverage.Missing++
	if got, err := f.ReceiptWindows(); err == nil || got != nil {
		t.Fatal("coverage mismatch disclosed windows")
	}
}

func TestVisibleReceiptWindowsKeepOriginalOrder(t *testing.T) {
	f := coverageTriageExample()
	base := f.Events[0]
	f.Events = nil
	for i, b := range []int{1, 2, 3, 1, 3, 1} {
		e := base
		e.EventRef = fmt.Sprintf("%064x", i+1)
		e.Bucket = fmt.Sprintf("%064x", b)
		e.ReceivedAt = time.Unix(1, int64(i)).UTC().Format(time.RFC3339Nano)
		if i == 0 || i == 4 {
			e.Receipt = Stale
		}
		f.Events = append(f.Events, e)
	}
	for _, mask := range [][]bool{nil, {}, make([]bool, 5), make([]bool, 7)} {
		if got, err := f.VisibleReceiptWindows(mask); err != ErrInvalidTriage || got != nil {
			t.Fatal("failed open with incomplete mask")
		}
	}
	if got, err := f.VisibleReceiptWindows(make([]bool, 6)); err != nil || len(got) != 0 {
		t.Fatal("no matches leaked a group")
	}
	mask := []bool{false, false, true, true, true, true}
	rows, err := f.VisibleReceiptWindows(mask)
	if err != nil || len(rows) != 2 {
		t.Fatal(err)
	}
	for i, w := range rows {
		if w.Group != i+1 || w.Count != 2 || w.Stale != i || w.Between != 1 || w.Tied != 0 || w.First.Nanosecond() != 3-i || w.Last.Nanosecond() != 5-i {
			t.Fatalf("included a hidden receipt or reordered groups: %+v", w)
		}
	}
	f.Events[0].Bucket = ""
	if got, err := f.VisibleReceiptWindows(mask); err != ErrInvalidTriage || got != nil {
		t.Fatal("skipped validation of excluded event")
	}
}

func TestReceiptWindowDistinctInstants(t *testing.T) {
	f := coverageTriageExample()
	e := f.Events[0]
	f.Events = nil
	for i, value := range [][2]int{{1, 5}, {2, 5}, {1, 5}, {1, 8}, {1, 4}, {1, 4}, {2, 5}, {1, 5}} {
		e.EventRef = fmt.Sprintf("%064x", i+1)
		e.Bucket = fmt.Sprintf("%064x", value[0])
		e.ReceivedAt = time.Unix(1, int64(value[1])).UTC().Format(time.RFC3339Nano)
		f.Events = append(f.Events, e)
	}
	for _, sample := range []struct {
		mask []bool
		want [2][3]int
	}{
		{nil, [2][3]int{{6, 3, 3}, {2, 1, 2}}},
		{[]bool{false, true, true, false, true, true, false, false}, [2][3]int{{3, 2, 2}, {1, 1, 1}}},
	} {
		var rows []ReceiptWindow
		var err error
		if sample.mask == nil {
			rows, err = f.ReceiptWindows()
		} else {
			rows, err = f.VisibleReceiptWindows(sample.mask)
		}
		if err != nil || len(rows) != len(sample.want) {
			t.Fatal("missing groups", err)
		}
		for i, row := range rows {
			if [3]int{row.Count, row.Instants, row.Peak} != sample.want[i] {
				t.Fatal("wrong visible population", row)
			}
		}
	}
}
