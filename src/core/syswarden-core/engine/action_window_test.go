package engine

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type bundledPolicy struct {
	service, action string
	count, seconds  int
	category        string
	eligible        bool
}

// The expected digest is derived independently from the reviewed WP15
// inventory with a default of five observations in sixty seconds.
func bundledPolicies(t *testing.T, detector *Engine) map[string]bundledPolicy {
	t.Helper()
	policies := make(map[string]bundledPolicy)
	add := func(r RuleDef) {
		value := bundledPolicy{r.Service, r.Action, r.Threshold, r.Window, r.RiskCategory, r.MetricEligible}
		if old, ok := policies[r.ID]; ok && old != value {
			t.Fatal("inconsistent action within one rule", r.ID)
		}
		policies[r.ID] = value
	}
	for _, r := range detector.regexRules {
		add(r.def)
	}
	for _, rules := range detector.patternToRule {
		for _, r := range rules {
			add(r)
		}
	}
	h := sha256.New()
	for _, id := range slices.Sorted(maps.Keys(policies)) {
		p := policies[id]
		fmt.Fprintf(h, "%s %s %s %d %d %s %t\n", id, p.service, p.action, p.count, p.seconds, p.category, p.eligible)
	}
	if len(policies) != 78 || fmt.Sprintf("%x", h.Sum(nil)) != "ebe337a17f0d7c1ed24afdb340798a730f30ab17cc84950bda3ba10e7428a1ec" {
		t.Fatal("review compiled action metadata against the WP15 inventory")
	}
	return policies
}

func TestBundledActionWindows(t *testing.T) {
	detector := newProductionTestEngine(t)
	policies := bundledPolicies(t, detector)
	for _, id := range slices.Sorted(maps.Keys(policies)) {
		p := policies[id]
		if p.action != "track" {
			continue
		}
		for _, host := range []string{"192.0.2.41", "2001:db8::41"} {
			t.Run(id+"/"+host, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var e Engine
					record := func(want bool) {
						t.Helper()
						if e.EvaluateThreshold(host, id, p.count, p.seconds) != want {
							t.Fatal("unexpected threshold decision")
						}
					}
					for i := 1; i < p.count; i++ {
						record(false)
					}
					time.Sleep(time.Duration(p.seconds) * time.Second)
					e.collectThresholds()
					record(true)
					record(false)
					time.Sleep(time.Duration(p.seconds+1) * time.Second)
					e.collectThresholds()
					if len(e.tracker) != 0 {
						t.Fatal("expired observation survived cleanup")
					}
					for i := 1; i < p.count; i++ {
						record(false)
					}
					record(true)
				})
			})
		}
	}
}

func TestThresholdCleanupUsesEffectiveWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := Engine{defaultThreshold: 2, defaultWindow: 7200}
		const source = "2001:db8::42"
		long := func() bool { return e.EvaluateThreshold(source, "long", 0, 0) }
		short := func() bool { return e.EvaluateThreshold(source, "short", 2, 60) }
		if long() || short() {
			t.Fatal("first observation triggered")
		}
		time.Sleep(3601 * time.Second)
		e.collectThresholds()
		if len(e.tracker) != 1 || !long() || short() {
			t.Fatal("fixed cleanup horizon changed a decision")
		}
		time.Sleep(61 * time.Second)
		e.collectThresholds()
		if e.tracker != nil {
			t.Fatal("empty tracker retained after cleanup")
		}
	})
}

func TestThresholdBurstAndPartialExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var e Engine
		const threshold = 65536
		key := trackingKey{source: "2001:db8::8", rule: "synthetic"}
		record := func() bool { return e.EvaluateThreshold(key.source, key.rule, threshold, 60) }
		burst := func(size int) {
			t.Helper()
			for range size {
				if record() {
					t.Fatal("burst crossed the threshold early")
				}
			}
		}
		check := func(want int, buckets ...eventBucket) {
			t.Helper()
			state := e.tracker[key]
			if state.pending != want || !slices.Equal(state.events, buckets) {
				t.Fatalf("pending = %d, buckets = %v", state.pending, state.events)
			}
		}
		start := time.Now().Unix()
		burst(threshold - 3)
		check(threshold-3, eventBucket{start, threshold - 3})
		time.Sleep(time.Second)
		burst(2)
		time.Sleep(59 * time.Second)
		e.collectThresholds()
		check(threshold-1, eventBucket{start, threshold - 3}, eventBucket{start + 1, 2})
		time.Sleep(time.Second)
		burst(threshold - 3)
		check(threshold-1, eventBucket{start + 1, 2}, eventBucket{start + 61, threshold - 3})
		if !record() || len(e.tracker) != 0 {
			t.Fatal("partial expiry lost the crossing or retained a completed window")
		}
	})
}

func TestThresholdLongWindowReleasesExpiredBuckets(t *testing.T) {
	for _, step := range []string{"cleanup", "admission"} {
		t.Run(step, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var e Engine
				key := trackingKey{source: "2001:db8::8", rule: "synthetic"}
				record := func() bool { return e.EvaluateThreshold(key.source, key.rule, 257, 256) }
				for range 256 {
					if record() {
						t.Fatal("early crossing")
					}
					time.Sleep(time.Second)
				}
				// Leave room for another record so append alone cannot
				// detach the live suffix from the original allocation.
				state := e.tracker[key]
				prior := make([]eventBucket, len(state.events), 512)
				copy(prior, state.events)
				state.events = prior
				e.tracker[key] = state
				time.Sleep(224 * time.Second)
				if step == "cleanup" {
					e.collectThresholds()
				}
				if record() {
					t.Fatal("expired seconds contributed to a crossing")
				}
				want := slices.Clone(prior[224:])
				want = append(want, eventBucket{time.Now().Unix(), 1})
				clear(prior)
				got := e.tracker[key]
				if got.pending != 33 || !slices.Equal(got.events, want) {
					t.Fatal("retained old storage or changed an inclusive boundary")
				}
				for range 223 {
					if record() {
						t.Fatal("early crossing after expiry")
					}
				}
				if !record() || len(e.tracker) != 0 {
					t.Fatal("lost crossing after expiry")
				}
			})
		})
	}
}

func TestThresholdWindowClockRollback(t *testing.T) {
	w := eventWindow{seconds: 60}
	for _, second := range []int64{9, 10, 70, 71, 71, 72} {
		w.trim(second)
		w.record(second)
	}
	w.trim(70)
	w.record(70)
	if w.pending != 5 || !slices.Equal(w.events, []eventBucket{{70, 2}, {71, 2}, {72, 1}}) {
		t.Fatal("rollback lost pending attempts or resurrected expired attempts", w)
	}
	w.trim(69)
	w.record(69)
	w.record(71)
	if w.pending != 7 || !slices.Equal(w.events, []eventBucket{{69, 1}, {70, 2}, {71, 3}, {72, 1}}) {
		t.Fatal("out-of-order counters", w)
	}
	w.trim(131)
	if w.pending != 4 || !slices.Equal(w.events, []eventBucket{{71, 3}, {72, 1}}) {
		t.Fatal("wrong inclusive cutoff after a clock correction", w)
	}
}

func TestThresholdSparseCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var e Engine
		const peak = 4096
		const retained = peak / 8
		record := func(i int) bool {
			seconds := 60
			if i < retained {
				seconds = 3600
			}
			return e.EvaluateThreshold(fmt.Sprintf("2001:db8::%x", i+1), "synthetic", 2, seconds)
		}
		for i := range peak {
			if record(i) {
				t.Fatal("first observation triggered")
			}
		}
		original := e.tracker
		for i := peak / 2; i < peak; i++ {
			if !record(i) {
				t.Fatal("lost crossing before cleanup")
			}
		}
		time.Sleep(60 * time.Second)
		e.collectThresholds()
		if len(e.tracker) != peak/2 || e.trackerPeak != peak {
			t.Fatal("premature cleanup at the inclusive boundary")
		}
		time.Sleep(time.Second)
		e.collectThresholds()
		if len(e.tracker) != retained || e.trackerPeak != retained {
			t.Fatal("incorrect live count or high-water mark")
		}
		clear(original)
		time.Sleep((3600 - 61) * time.Second)
		e.collectThresholds()
		for i := range retained {
			if !record(i) {
				t.Fatal("lost live window during compaction", i)
			}
		}
		e.collectThresholds()
		if e.tracker != nil || e.trackerPeak != 0 || record(retained) {
			t.Fatal("cleanup retained a completed or expired window")
		}
	})
}

func BenchmarkThresholdSparseCleanup(b *testing.B) {
	for _, size := range []int{4096, 65536} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			keys := make([]trackingKey, size)
			for i := range keys {
				keys[i] = trackingKey{source: fmt.Sprintf("2001:db8::%x", i), rule: "synthetic"}
			}
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				e := Engine{tracker: make(map[trackingKey]eventWindow, size), trackerPeak: size}
				now := time.Now().Unix()
				for i, key := range keys {
					second := now - 61
					if i < size/8 {
						second = now
					}
					e.tracker[key] = eventWindow{seconds: 60, events: []eventBucket{{second, 1}}, pending: 1}
				}
				b.StartTimer()
				e.collectThresholds()
				if len(e.tracker) != size/8 || e.trackerPeak != size/8 {
					b.Fatal("incorrect sparse cleanup")
				}
			}
		})
	}
}

// Share one tracker across all rules, sources and cleanup. Each worker
// owns one key so that every decision has a deterministic expectation.
func TestBundledTrackingIsolation(t *testing.T) {
	policies := bundledPolicies(t, newProductionTestEngine(t))
	synctest.Test(t, func(t *testing.T) {
		var e Engine
		var workers sync.WaitGroup
		keys := 0
		for id, p := range policies {
			if p.action != "track" {
				continue
			}
			for _, host := range []string{"192.0.2.41", "192.0.2.42", "2001:db8::41", "2001:db8::42"} {
				keys++
				workers.Go(func() {
					for i := 1; i <= p.count*2+1; i++ {
						if e.EvaluateThreshold(host, id, p.count, p.seconds) != (i%p.count == 0) {
							t.Error("unexpected shared counter decision", id, host, i)
						}
					}
				})
			}
		}
		workers.Go(func() {
			for range 4 {
				e.collectThresholds()
			}
		})
		workers.Wait()
		if keys != 128 || len(e.tracker) != keys {
			t.Fatal("counter collision or missing policy", keys, len(e.tracker))
		}
		for key, state := range e.tracker {
			if len(state.events) != 1 || state.pending != 1 || state.events[0].count != 1 ||
				state.seconds != int64(policies[key.rule].seconds) {
				t.Fatal("residual window mixed across keys", key)
			}
		}
	})
}

// Writers sharing a key must produce exactly one decision per complete
// threshold. Arrival order is deliberately unspecified within each second.
func TestBundledTrackingSharedKey(t *testing.T) {
	policies := bundledPolicies(t, newProductionTestEngine(t))
	for _, id := range slices.Sorted(maps.Keys(policies)) {
		p := policies[id]
		if p.action != "track" {
			continue
		}
		t.Run(id, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var e Engine
				const source = "2001:db8::17"
				evaluate := func() bool { return e.EvaluateThreshold(source, id, p.count, p.seconds) }
				burst := func() {
					decisions := make(chan bool, 3*p.count-1)
					var writers sync.WaitGroup
					for i := range 4 {
						writers.Go(func() {
							for j := i; j < cap(decisions); j += 4 {
								decisions <- evaluate()
							}
						})
					}
					writers.Go(e.collectThresholds)
					writers.Wait()
					close(decisions)
					triggered := 0
					for yes := range decisions {
						if yes {
							triggered++
						}
					}
					if triggered != 2 {
						t.Fatal("unexpected decisions", triggered)
					}
				}
				burst()
				time.Sleep(time.Duration(p.seconds) * time.Second)
				if !evaluate() {
					t.Fatal("lost the partial window at its inclusive boundary")
				}
				burst()
				time.Sleep(time.Duration(p.seconds+1) * time.Second)
				if evaluate() {
					t.Fatal("expired shared window triggered")
				}
			})
		})
	}
}
