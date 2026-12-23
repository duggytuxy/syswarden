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
