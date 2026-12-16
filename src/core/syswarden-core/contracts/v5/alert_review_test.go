package v5

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

func alertExample() AlertReview {
	return AlertReview{
		Scope: strings.Repeat("a", 64), Revision: 1, At: 1800000020, Until: 1800000060,
		Identity:   NodeIdentity{ClusterID: "lab", NodeID: "node", Epoch: "first"},
		IncidentID: "evaluation." + strings.Repeat("b", 64), EventSHA256: strings.Repeat("c", 64), DecisionSHA256: strings.Repeat("d", 64),
		Sequence: 1, ReceiptState: Present, ClockQuality: "unknown", Layer: Field{Present, "L4"}, ObservedSeverity: Field{State: Unavailable},
		Verdict: Field{Present, "block"}, DecisionSeverity: Field{Present, "high"}, Bound: true, Degraded: true, Evaluations: 1,
	}
}

func TestAlertReviewWire(t *testing.T) {
	want, err := os.ReadFile("../../../../../testdata/contracts/v5-alert-review.json")
	if err != nil {
		t.Fatal(err)
	}
	r := alertExample()
	data, err := EncodeAlertReview(r)
	if err != nil || !bytes.Equal(append(data, '\n'), want) {
		t.Fatal("alert wire contract changed", err)
	}
	r.Layer = Field{Partial, "L2"}
	r.ReceiptState = Stale
	r.ClockQuality = "unsynchronized"
	r.Sequence = math.MaxUint64 - 1
	r.ObservedSeverity = Field{Stale, "informational"}
	r.DecisionSeverity = Field{Partial, "informational"}
	r.Verdict = Field{Stale, "observe"}
	r.Identity.NodeID = strings.Repeat("n", MaxIdentifierBytes)
	r.Identity.Epoch, r.Identity.ClusterID = r.Identity.NodeID, r.Identity.NodeID
	r.MissingSources, r.Evaluations, r.Unbound, r.MissingClaims, r.Contradicting = 64, 100, 99, 100, 56
	wire, err := EncodeAlertReview(r)
	var f alertFrame
	if err != nil || len(wire) > MaxAlertReviewBytes || json.Unmarshal(wire, &f) != nil || len(f.Lines) != 9 {
		t.Fatal("maximum review failed", err)
	}
	if f.Lines[4] != "Layer partial/L2 / observed severity stale/informational" ||
		f.Lines[5] != "Intent stale/observe / severity partial/informational / inputs bound" ||
		f.Lines[8] != "Enforcement: unverified" {
		t.Fatal("lost qualifiers")
	}
	for _, line := range f.Lines {
		if len(line) > 80 {
			t.Fatal("narrow display overflow")
		}
	}
}

func TestAlertReviewInvalid(t *testing.T) {
	for name, change := range map[string]func(*AlertReview){
		"node":                  func(r *AlertReview) { r.Identity.NodeID = "\n" },
		"revision":              func(r *AlertReview) { r.Revision = 0 },
		"scope":                 func(r *AlertReview) { r.Scope = strings.Repeat("0", 64) },
		"time":                  func(r *AlertReview) { r.At = 0 },
		"deadline":              func(r *AlertReview) { r.Until = r.At },
		"extension":             func(r *AlertReview) { r.Until = r.At + 91 },
		"sequence":              func(r *AlertReview) { r.Sequence = 0 },
		"digest":                func(r *AlertReview) { r.EventSHA256 = "bad" },
		"incident":              func(r *AlertReview) { r.IncidentID = r.EventSHA256 },
		"layer":                 func(r *AlertReview) { r.Layer.Value = "raw" },
		"verdict":               func(r *AlertReview) { r.Verdict.Value = "enforced" },
		"severity":              func(r *AlertReview) { r.ObservedSeverity.Value = "low" },
		"unbound verdict":       func(r *AlertReview) { r.Bound = false; r.Unbound = 1 },
		"missing selected pair": func(r *AlertReview) { r.Unbound = r.Evaluations },
		"counts":                func(r *AlertReview) { r.MissingClaims = 256 },
		"negative":              func(r *AlertReview) { r.Contradicting = -1 },
		"hidden gaps":           func(r *AlertReview) { r.Degraded = false; r.ClockQuality = "synchronized"; r.MissingSources = 1 },
		"overflow":              func(r *AlertReview) { r.Evaluations = math.MaxInt },
	} {
		t.Run(name, func(t *testing.T) {
			r := alertExample()
			change(&r)
			if raw, err := EncodeAlertReview(r); raw != nil || err != ErrAlertReview {
				t.Fatal("accepted invalid alert")
			}
		})
	}
}
