package engine

import (
	"fmt"
	"testing"
	"time"
)

func TestNoticePairingRetainsOnlyLiveFingerprints(t *testing.T) {
	const peak, retained = 4096, 512
	const threshold = (peak + retained) / 2
	for _, mode := range []string{"paired", "expired"} {
		t.Run(mode, func(t *testing.T) {
			e := newNoticeEngineWithWindow(t, threshold, 3600)
			now := time.Unix(1_800_000_000, 0)
			e.ingressNow = func() time.Time { return now }
			hosts := [2]string{"192.0.2.31", "2001:db8::31"}
			seen := [2]int{}
			deliver := func(i int, counterpart bool) {
				t.Helper()
				family := i % 2
				source := IngressSourceDirect
				if (family == 1) != counterpart {
					source = IngressSourceUDS
				}
				line := fmt.Sprintf("%s notice from 192.0.2.99 sequence %d", hosts[family], i)
				if counterpart {
					if e.ScanIngress(source, line+"\n") != nil {
						t.Fatal("paired delivery counted again", i)
					}
					return
				}
				m := e.ScanIngress(source, line+"\r\n")
				if m == nil || m.Host.String() != hosts[family] || m.Payload != line ||
					m.ObservationModel != IngressCorrelationModel || m.Action != "track" ||
					m.RuleID != "notice" || m.Threshold != threshold || m.Window != 3600 {
					t.Fatal("notice changed source, policy or accounting", i)
				}
				seen[family]++
				if e.EvaluateThreshold(m.Host.String(), m.RuleID, m.Threshold, m.Window) != (seen[family] == threshold) {
					t.Fatal("unexpected threshold decision", i)
				}
			}
			for i := range peak - retained {
				deliver(i, false)
			}
			if mode == "expired" {
				now = now.Add(ingressDedupWindow / 2)
			}
			for i := peak - retained; i < peak; i++ {
				deliver(i, false)
				deliver(i, false)
			}
			if e.ingressPeak != peak || e.ingressCount != peak+retained ||
				seen != [2]int{threshold, threshold} || len(e.tracker) != 0 {
				t.Fatal("repeated observations skewed the fingerprint peak or crossing")
			}
			original := e.ingressPending
			remaining := 2 * retained
			if mode == "paired" {
				for i := range peak - retained {
					deliver(i, true)
				}
			} else {
				now = now.Add(ingressDedupWindow/2 + time.Nanosecond)
				deliver(peak-retained, true)
				remaining--
			}
			// Live queues must no longer depend on the burst allocation.
			clear(original)
			if e.ingressPeak != retained || len(e.ingressPending) != retained || e.ingressCount != remaining {
				t.Fatal("sparse pairing retained the original allocation or lost a queue")
			}
			assertIngressCorrelationInvariants(t, e)
			now = time.Unix(1_800_000_000, 0).Add(ingressDedupWindow)
			if mode == "expired" {
				now = now.Add(ingressDedupWindow / 2)
			}
			for i := peak - retained; i < peak; i++ {
				if i != peak-retained || mode == "paired" {
					deliver(i, true)
				}
				deliver(i, true)
			}
			if e.ingressCount != 0 || !e.ingressDegradedUntil.IsZero() {
				t.Fatal("inclusive pairing boundary lost an observation or reported eviction")
			}
			assertIngressCorrelationInvariants(t, e)
			deliver(0, false)
			deliver(1, false)
		})
	}
}
