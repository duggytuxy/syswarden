package engine

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// The expected digest is derived independently from the reviewed WP15
// inventory with a default of five observations in sixty seconds.
func TestBundledActionWindows(t *testing.T) {
	detector := newProductionTestEngine(t)
	type policy struct {
		service, action string
		count, seconds  int
		category        string
		eligible        bool
	}
	policies := make(map[string]policy)
	add := func(r RuleDef) {
		value := policy{r.Service, r.Action, r.Threshold, r.Window, r.RiskCategory, r.MetricEligible}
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
