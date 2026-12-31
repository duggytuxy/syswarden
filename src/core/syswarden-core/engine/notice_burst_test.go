package engine

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// Each pair of producers delivers the same benign notices in opposite
// orders. Keep the receiver clock fixed within a burst so CPU speed cannot
// turn a delivery into an expired pair.
func noticeBurst(t testing.TB, count int) func() {
	t.Helper()
	e := newNoticeEngineWithWindow(t, count/2, 60)
	now := time.Unix(1_800_000_000, 0)
	e.ingressNow = func() time.Time { return now }
	addresses := [2]string{"192.0.2.31", "2001:db8::31"}
	records := make([]string, count)
	direct, uds := make([]string, count), make([]string, count)
	for i := range records {
		records[i] = fmt.Sprintf("%s notice from 192.0.2.99 sequence %d", addresses[i%2], i)
		direct[i] = records[i] + "\r\n"
		uds[i] = records[i] + "\n"
	}
	return func() {
		now = now.Add(ingressDedupWindow + time.Nanosecond)
		first, second := make([]*Match, count), make([]*Match, count)
		var wg sync.WaitGroup
		before := e.IngressAccounting()
		wg.Go(func() {
			for i, line := range direct {
				first[i] = e.ScanIngress(IngressSourceDirect, line)
			}
		})
		wg.Go(func() {
			for i := count - 1; i >= 0; i-- {
				second[i] = e.ScanIngress(IngressSourceUDS, uds[i])
			}
		})
		wg.Wait()
		n := uint64(len(records))
		after := e.IngressAccounting()
		collectors := e.CollectorAccounting()
		if collectors.Direct != (CollectorCounts{Delivered: after.Paired}) || collectors.Direct != collectors.Socket || collectors.Paired != after.Paired {
			t.Fatal("collector imbalance after concurrent burst", collectors)
		}
		if after.Direct-before.Direct != n || after.Socket-before.Socket != n || after.Paired-before.Paired != n || after.Pending != 0 || after.Expired != 0 || after.Evicted != 0 {
			t.Fatal("collector accounting mismatch", before, after)
		}
		for i, m := range first {
			if (m == nil) == (second[i] == nil) {
				t.Fatalf("expected one match for record %d", i)
			}
			if m == nil {
				m = second[i]
			}
			if m.Action != "track" || m.Host.String() != addresses[i%2] || m.Payload != records[i] ||
				m.ObservationModel != IngressCorrelationModel || !m.ObservedAt.Equal(now) {
				t.Fatalf("unexpected match for record %d", i)
			}
		}
		if e.ingressCount != 0 || len(e.ingressPending) != 0 || e.ingressOrder.Len() != 0 || !e.ingressDegradedUntil.IsZero() {
			t.Fatal("pairing state after complete burst")
		}
	}
}

func TestNoticeBurstPairsEachRecordOnce(t *testing.T) {
	for _, size := range []int{32, 256, 2048} {
		run := noticeBurst(t, size)
		for range 4 {
			run()
		}
	}
}

func BenchmarkNoticeBurst(b *testing.B) {
	for _, size := range []int{32, 256, 2048} {
		b.Run(fmt.Sprintf("%d", size), func(b *testing.B) {
			run := noticeBurst(b, size)
			b.ReportAllocs()
			for b.Loop() {
				run()
			}
			b.ReportMetric(float64(size*2), "deliveries/op")
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*size*2), "ns/delivery")
		})
	}
}

func TestNoticeAccountingSeparatesEvictionExpiryAndPairs(t *testing.T) {
	e := newNoticeEngineWithWindow(t, 2, 60)
	now := time.Unix(1_800_000_000, 0)
	e.ingressNow = func() time.Time { return now }
	const notice = "192.0.2.31 notice from 192.0.2.99"
	e.ScanIngress(IngressSourceUDS, "unmatched")
	e.ScanIngress(IngressSource(0), notice)
	if e.IngressAccounting() != (IngressCounts{}) {
		t.Fatal("counted an ineligible record")
	}
	for range ingressPendingLimit + 1 {
		if e.ScanIngress(IngressSourceDirect, notice) == nil {
			t.Fatal("lost direct notice")
		}
	}
	want := IngressCounts{Direct: ingressPendingLimit + 1, Pending: ingressPendingLimit, Evicted: 1}
	if got := e.IngressAccounting(); got != want {
		t.Fatal("eviction at capacity", got)
	}
	now = now.Add(ingressDedupWindow)
	if e.ScanIngress(IngressSourceUDS, notice) != nil {
		t.Fatal("missed pair at window boundary")
	}
	want.Socket++
	want.Paired++
	want.Pending--
	now = now.Add(time.Nanosecond)
	if got := e.IngressAccounting(); got != want {
		t.Fatal("snapshot consumed pending records", got)
	}
	e.ScanIngress(IngressSourceUDS, notice)
	want.Socket++
	want.Expired = ingressPendingLimit - 1
	want.Pending = 1
	if got := e.IngressAccounting(); got != want {
		t.Fatal("lost distinction between expiry and eviction", got)
	}
	if e.ScanIngress(IngressSourceDirect, notice) != nil {
		t.Fatal("missed pair after expiry")
	}
	want.Direct++
	want.Paired++
	want.Pending = 0
	if got := e.IngressAccounting(); got != want {
		t.Fatal("failed to drain", got)
	}
}

func TestNoticeAccountingAttributesLossToOriginalCollector(t *testing.T) {
	e := newNoticeEngineWithWindow(t, 2, 60)
	now := time.Unix(1_800_000_000, 0)
	e.ingressNow = func() time.Time { return now }
	deliver := func(source IngressSource, record, model string) {
		t.Helper()
		m := &Match{RuleID: "notice"}
		if e.acceptIngress(source, record, m) != (model != "") || m.ObservationModel != model {
			t.Fatal("unexpected admission or pairing coverage")
		}
	}
	deliver(IngressSourceUDS, "first", IngressCorrelationModel)
	for range ingressPendingLimit - 1 {
		deliver(IngressSourceDirect, "second", IngressCorrelationModel)
	}
	deliver(IngressSourceDirect, "third", IngressCorrelationDegradedModel)
	want := IngressCollectors{
		Direct: CollectorCounts{Delivered: ingressPendingLimit, Pending: ingressPendingLimit, Degraded: 1},
		Socket: CollectorCounts{Delivered: 1, Evicted: 1},
	}
	if got := e.CollectorAccounting(); got != want {
		t.Fatal("loss charged to arriving collector", got)
	}
	now = now.Add(ingressDedupWindow)
	deliver(IngressSourceUDS, "third", "")
	deliver(IngressSourceUDS, "fourth", IngressCorrelationDegradedModel)
	want.Paired++
	want.Direct.Pending--
	want.Socket.Delivered += 2
	want.Socket.Pending++
	want.Socket.Degraded++
	now = now.Add(time.Nanosecond)
	if got := e.CollectorAccounting(); got != want {
		t.Fatal("snapshot consumed records or counted a paired delivery as degraded", got)
	}
	deliver(IngressSourceDirect, "fourth", "")
	want.Paired++
	want.Direct.Delivered++
	want.Direct.Expired = ingressPendingLimit - 1
	want.Direct.Pending = 0
	want.Socket.Pending = 0
	deliver(IngressSourceUDS, "fifth", IngressCorrelationModel)
	want.Socket.Delivered++
	want.Socket.Pending++
	if got := e.CollectorAccounting(); got != want {
		t.Fatal("pairing recovery changed retained counts", got)
	}
}
